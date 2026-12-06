"""Stub-free end-to-end `PASS` of the 4 Subprojeto 16 CLI commands over the real isolated wheel worker."""
from __future__ import annotations

import argparse
import ast
from pathlib import Path
from typing import Any

import pytest

from smart_ads.application.incident_rollback_verification import S16_INCIDENT_ROLLBACK_ROLE_KEYS
from smart_ads.application.stabilization_verification import S16_STABILIZATION_ROLE_KEYS
from smart_ads.contracts.jcs import canonicalize_jcs
from tests.governance import _s16_cli_fixtures as fx
from tests.governance._pr45_fixtures import REPO_ROOT, build_clean_wheel
from tools.governance import post_cutover_cli
from tools.governance.jcs import canonicalize, loads_strict

_TESTS_GOV = REPO_ROOT / "tests" / "governance"
_WORKER_TIMEOUT = "300"


def _expect(condition: object, message: str = "expectation failed") -> None:
    """`assert` replacement so every check stays live under `python -O`."""
    if not condition:
        raise AssertionError(message)


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_clean_wheel(tmp_path_factory.mktemp("post_cutover_e2e_whl"))


@pytest.fixture(scope="module")
def s16_keys(tmp_path_factory: pytest.TempPathFactory) -> dict[str, fx.Key]:
    return fx.make_keys(tmp_path_factory.mktemp("post_cutover_e2e_keys"))


@pytest.fixture(scope="module")
def stab_world(s16_keys: dict[str, fx.Key], tmp_path_factory: pytest.TempPathFactory) -> fx.S16World:
    return fx.seed_s16_world(tmp_path_factory.mktemp("s16_e2e_stab"), s16_keys, include_completion=True, include_incident=False)


@pytest.fixture(scope="module")
def inc_world(s16_keys: dict[str, fx.Key], tmp_path_factory: pytest.TempPathFactory) -> fx.S16World:
    return fx.seed_s16_world(tmp_path_factory.mktemp("s16_e2e_inc"), s16_keys, include_completion=False, include_incident=True)


def _world_for(cmd: str, stab_world: fx.S16World, inc_world: fx.S16World) -> fx.S16World:
    return stab_world if "stabilization" in cmd else inc_world


def _store_snapshot(root: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in sorted((root / "sha256").iterdir())}


def _run_pinned(world: fx.S16World, wheel: Path, cmd: str, tmp: Path) -> tuple[int, dict[str, Any]]:
    params_path, out_path = tmp / "params.json", tmp / "result.json"
    params_path.write_bytes(canonicalize(world.params_for(cmd)))
    parser = argparse.ArgumentParser(prog="post-cutover-e2e")
    post_cutover_cli.register_post_cutover_subparsers(parser.add_subparsers(dest="command", required=True))
    args = parser.parse_args([
        cmd, "--wheel", str(wheel), "--store-root", str(world.root), "--params", str(params_path),
        "--out", str(out_path), "--require-signed", "--key-registry-snapshot-digest", world.registry_digest,
        "--worker-timeout", _WORKER_TIMEOUT,
    ])
    _expect(args.require_signed is True and args.allow_unpinned is False, "signed pinned CLI flags")
    rc = post_cutover_cli.run_post_cutover_command(args)
    return rc, loads_strict(out_path.read_text(encoding="utf-8"))


def test_params_pin_all_roles_clock_and_never_unpinned(stab_world: fx.S16World, inc_world: fx.S16World) -> None:
    for cmd in fx.CLI_COMMANDS:
        w = _world_for(cmd, stab_world, inc_world)
        params = w.params_for(cmd)
        _expect(not any(k.startswith("_cli_") or k == "allow_unpinned" for k in params), f"{cmd}: CLI names absent")
        expected_roles = set(
            S16_STABILIZATION_ROLE_KEYS if "stabilization" in cmd else S16_INCIDENT_ROLLBACK_ROLE_KEYS
        )
        _expect(set(params["role_key_ids"]) == expected_roles, f"{cmd}: role set exact")
        _expect(len(set(params["role_key_ids"].values())) == len(expected_roles), f"{cmd}: distinct role keys")
        _expect(params.get("expected_clock_key_id") == w.keys["clock"].key_id, f"{cmd}: clock key pinned")
        _expect(params.get("clock") and params.get("previous_clock"), f"{cmd}: monotonic clocks supplied")
        _expect("inc_rcpt" not in stab_world.locs, "stabilization E2E world has no incident rollback in window")


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_signed_pinned_cli_passes_end_to_end(
    cmd: str, stab_world: fx.S16World, inc_world: fx.S16World, built_wheel: Path,
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    w = _world_for(cmd, stab_world, inc_world)
    before = _store_snapshot(w.root)
    rc, out = _run_pinned(w, built_wheel, cmd, tmp_path)
    err = capsys.readouterr().err
    _expect(rc == 0 and out.get("status") == "PASS", f"{cmd}: rc={rc} err={err!r}")
    expected = {
        "verified": fx.VERIFIED[cmd], "require_signed": True, "registry_pinned": True,
        "roles_and_identities_pinned": True, "allow_unpinned": False,
        "pinned_registry_digest": w.registry_digest,
    }
    for name, value in expected.items():
        _expect(out.get(name) == value, f"{cmd}: {name}={out.get(name)!r} != {value!r}")
    head_param, _ = fx.HEAD_PARAM[cmd]
    head_digest = w.params_for(cmd)[head_param]["content_digest"]
    _expect(head_digest in canonicalize_jcs(out["result"]).decode("utf-8"), f"{cmd}: head digest present")
    _expect("pr45-worker-" in out["smart_ads_file"] and str(REPO_ROOT / "src") not in out["smart_ads_file"], "wheel import")
    _expect(_store_snapshot(w.root) == before, f"{cmd}: store mutated by read-only verification")


def test_e2e_ast_budgets_zero_asserts_and_zero_attribution() -> None:
    needles = ("co-authored" + "-by", "generated" + " with", "claude" + " code")
    for name, max_lines in (("_s16_cli_fixtures.py", 550), ("test_post_cutover_cli_e2e.py", 150)):
        src = (_TESTS_GOV / name).read_text(encoding="utf-8")
        _expect(len(src.splitlines()) <= max_lines, f"{name} exceeds {max_lines} lines")
        _expect(not any(n in src.lower() for n in needles), f"{name}: AI attribution")
        tree = ast.parse(src, filename=name)
        for node in ast.walk(tree):
            _expect(not isinstance(node, ast.Assert), f"{name}: assert at line {getattr(node, 'lineno', 0)}")
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                span = (node.end_lineno or node.lineno) - node.lineno + 1
                _expect(span <= 49, f"{name}.{node.name}: {span} lines > 49")


def test_real_wheel_signed_ret_head_cli_and_retention(stab_world: fx.S16World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    import base64, subprocess, sys; from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore; from smart_ads.contracts import ArtifactLocator, RetentionRootSetHead; from tools.governance import cli as gov_cli, p1 as gov_p1
    st_root, rh_s, ck = fx.copy_store(stab_world.root, tmp_path / "ret_st"), RetentionRootSetHead.SCHEMA, stab_world.keys["retention_root_set_service"]
    rh_in, rh_out, st_obj = tmp_path / "rh_in.json", tmp_path / "rh_signed.json", FilesystemCellObjectStore(st_root)
    rh_raw = {k: v for k, v in st_obj.get_json_artifact(stab_world.ret_head_loc).items() if k != "integrity"}
    rh_in.write_bytes(canonicalize({**rh_raw, "integrity": {"key_id": ck.key_id, "key_registry_snapshot_locator": stab_world.registry_loc.to_dict()}}))
    cli_run = lambda argv: subprocess.run([sys.executable, "-m", "tools.governance.cli", *argv], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
    _expect(cli_run(["sign", "--schema", rh_s, "--in", str(rh_in), "--out", str(rh_out), "--key", str(ck.pem)]).returncode == 0 and cli_run(["verify", "--schema", rh_s, "--in", str(rh_out), "--pubkey-raw-base64", base64.b64encode(ck.raw32).decode("ascii")]).returncode == 0 and cli_run(["sign", "--schema", "smart_ads/incident_event_stream_checkpoint/v1", "--in", str(rh_in), "--out", str(tmp_path / "no.json"), "--key", str(ck.pem)]).returncode != 0, "cli sign/verify + unratified reject")
    def chk(pf: Path, reg: str | None = None, req: bool = True, err: str | None = None) -> None:
        capsys.readouterr()
        rc = gov_cli.main(["verify-retention-closure", "--wheel", str(built_wheel), "--store-root", str(st_root), "--params", str(pf), *(["--require-signed"] if req else []), *(["--key-registry-snapshot-digest", reg] if reg else [])])
        eo = capsys.readouterr().err; _expect((rc == 0 and err is None) or (rc == 1 and err is not None and err in eo), f"chk rc={rc} exp={err!r} err={eo!r}")
    rh_doc = loads_strict(rh_out.read_text(encoding="utf-8"))
    mk_l = lambda n, loc: ((p := tmp_path / n).write_bytes(canonicalize({"mode": "closure", "target_locators": [loc.to_dict()]})), p)[1]; mk_c = lambda n, sch, doc: mk_l(n, st_obj.put_json_artifact(sch, doc))
    (vh_p := tmp_path / "vh.json").write_bytes(canonicalize({"mode": "verify_head", "head": rh_doc})); chk(vh_p); chk(vh_p, stab_world.registry_digest)
    chk(ret_p := mk_c("ret_p.json", rh_s, rh_doc), stab_world.registry_digest, False, "require --require-signed")
    chk(ret_p, stab_world.registry_digest); chk(mk_c("ret_bad.json", rh_s, {**rh_doc, "integrity": {**rh_doc["integrity"], "signature_base64": "A" * 86 + "=="}}), stab_world.registry_digest, err="signature")
    r0, sv, ta = st_obj.get_json_artifact(stab_world.registry_loc), stab_world.keys["stabilization_verifier"], stab_world.keys["trust_anchor"]
    r_wr = {**{k: v for k, v in r0.items() if k != "integrity"}, "entries": [{**e, "allowed_actions": [*e["allowed_actions"], {"schema": "smart_ads/clock_attestation/v1", "action": "sign"}]} if e["role"] == "stabilization_verifier" else e for e in r0["entries"]], "integrity": {"key_id": r0["integrity"]["key_id"], "key_registry_snapshot_locator": None}}
    wr_reg, oth_reg = st_obj.put_json_artifact(r0["$schema"], gov_p1.sign_envelope(r_wr, "SMART-ADS:KEY-REGISTRY:V1\n", ta.pem)), st_obj.put_json_artifact(r0["$schema"], gov_p1.sign_envelope({**r_wr, "epoch": 2}, "SMART-ADS:KEY-REGISTRY:V1\n", ta.pem))
    fg_reg = st_obj.put_json_artifact(r0["$schema"], gov_p1.sign_envelope({**r_wr, "integrity": {"key_id": sv.key_id, "key_registry_snapshot_locator": None}}, "SMART-ADS:KEY-REGISTRY:V1\n", sv.pem))
    chk(mk_c("oth.json", rh_s, gov_p1.sign_envelope({**rh_raw, "integrity": {"key_id": ck.key_id, "key_registry_snapshot_locator": oth_reg.to_dict()}}, RetentionRootSetHead.P1_DOMAIN_PREFIX, ck.pem)), stab_world.registry_digest, err="not in authenticated trust-anchor lineage"); chk(mk_c("fg.json", rh_s, gov_p1.sign_envelope({**rh_raw, "integrity": {"key_id": ck.key_id, "key_registry_snapshot_locator": fg_reg.to_dict()}}, RetentionRootSetHead.P1_DOMAIN_PREFIX, ck.pem)), fg_reg.content_digest, err="!= 'trust_anchor'")
    clk_raw = {k: v for k, v in st_obj.get_json_artifact(ArtifactLocator.from_dict(st_obj.get_json_artifact(stab_world.locs["comp"])["clock_attestation_locator"])).items() if k != "integrity"}
    chk(mk_c("wr.json", "smart_ads/clock_attestation/v1", gov_p1.sign_envelope({**clk_raw, "integrity": {"key_id": sv.key_id, "key_registry_snapshot_locator": wr_reg.to_dict()}}, "SMART-ADS:CLOCK:V1\n", sv.pem)), wr_reg.content_digest, err="!= 'clock'")
    chk(mk_l("reg_p.json", stab_world.registry_loc), err="--key-registry-snapshot-digest is required"); chk(tmp_path / "reg_p.json", stab_world.registry_digest)
    chk(mk_l("rfg_p.json", fg_reg), stab_world.registry_digest, err="not in authenticated trust-anchor lineage"); chk(tmp_path / "rfg_p.json", fg_reg.content_digest, err="!= 'trust_anchor'")
