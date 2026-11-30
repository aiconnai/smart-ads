"""Wave 2 regression tests for retained dirfds, under-lock Stage 5 clock, v1 upgrade, and CLI parity."""
from __future__ import annotations

import base64
import copy
from dataclasses import replace
import os
from pathlib import Path
from typing import Any

import pytest

from tools.governance import cli, decomposition as dec, decomposition_b2_cli as b2_cli, decomposition_fs as d_fs
from tools.governance.decomposition_scope import SourceSnapshot
from tools.governance.decomposition_d4_builders import DECOMPOSITION_HEAD_SCHEMA
from tools.governance.decomposition_envelope import build_decomposition_manifest_envelope
from tools.governance.decomposition_head import (
    DECOMPOSITION_HEAD_DOMAIN_PREFIX,
    build_decomposition_head_envelope,
    verify_decomposition_head,
)
from tools.governance.decomposition_local_runtime import (
    LocalFileProtectedRuntime,
    init_local_d4_runtime,
    upgrade_local_d4_runtime_v1,
)
from tools.governance.decomposition_runtime import MANIFEST, ClockInterval
from tools.governance.jcs import canonicalize, loads_strict

from tests.governance._decomposition_b2_fixtures import (
    DEFAULT_ISSUED,
    DEFAULT_NOW,
    build_ephemeral_b2_world,
    make_sample_source_and_entries,
    make_sequence_clock_provider,
    sign_and_put,
)
from tests.governance.test_decomposition_b2_cli import _write_world_files
from tests.governance.test_decomposition_b2_security_and_parity import _run_cli, _write_json


def _seed_sample_manifest_and_head(world: dict[str, Any]) -> tuple[Any, dict[str, Any], dict[str, Any], dict[str, Any]]:
    source, entries = make_sample_source_and_entries()
    man_u = build_decomposition_manifest_envelope(
        source,
        {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": dec.resolve_inventory(source), "entries": entries},
        generated_at=DEFAULT_ISSUED, signer_key_id=world["owner_key"][2],
        registry_locator=world["registry"][1], allow_synthetic_dispositions=True,
    )
    _, man_loc = sign_and_put(world["store"], man_u, world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])
    head_u = build_decomposition_head_envelope(
        world["store"], active_manifest_locator=man_loc, updated_at_utc=DEFAULT_ISSUED,
        update_kind="genesis", signer_key_id=world["head_service_key"][2], registry_locator=world["registry"][1],
    )
    _, head_loc = sign_and_put(world["store"], head_u, DECOMPOSITION_HEAD_DOMAIN_PREFIX, world["head_service_key"][0])
    return source, man_u, man_loc, head_loc


def _init_runtime(tmp_path: Path, world: dict[str, Any], *, name: str = "rt") -> Path:
    rt_dir = tmp_path / name
    init_local_d4_runtime(
        runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"], config=world["config"],
        adr_bytes=world["adr_bytes"], checkpoint_locator=world["checkpoint"][1],
        head_locator=world["head"][1], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]),
    )
    return rt_dir


def test_retained_protected_dir_fds_blocks_concurrent_rename_during_cli_and_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    rt_dir = _init_runtime(tmp_path, world)
    renamed_rt = tmp_path / "hijacked_rt_parent"
    with d_fs.retained_protected_dir_fds(store_root=world["store_root"], runtime_state_dir=rt_dir) as pfds:
        os.rename(rt_dir, renamed_rt)
        with pytest.raises(ValueError, match="protected runtime_state_dir"):
            d_fs.atomic_write_b2_json_out(
                renamed_rt / "new_subdir" / "out.json", {"ok": 1},
                allow_overwrite=True, runtime_state_dir=rt_dir, protected_dir_fds=pfds,
            )
    assert not (renamed_rt / "new_subdir").exists()

    w2 = build_ephemeral_b2_world(tmp_path / "cli_case")
    files2 = _write_world_files(tmp_path / "cli_case", w2)
    _, _, man_loc, _ = _seed_sample_manifest_and_head(w2)
    man_loc_p = _write_json(tmp_path / "cli_case" / "man_loc.json", man_loc)
    out_hijack = tmp_path / "cli_case" / "out_renamed_store" / "hijack.json"
    orig_build = b2_cli.build_decomposition_head_envelope

    def _rename_store_mid_cmd(*args: Any, **kwargs: Any) -> dict[str, Any]:
        res = orig_build(*args, **kwargs)
        os.rename(w2["store_root"], out_hijack.parent)
        return res

    monkeypatch.setattr(b2_cli, "build_decomposition_head_envelope", _rename_store_mid_cmd)
    rc = cli.main([
        "build-decomposition-head", "--store-root", str(w2["store_root"]),
        "--active-manifest-locator", str(man_loc_p), "--updated-at-utc", DEFAULT_ISSUED,
        "--update-kind", "genesis", "--signer-key-id", w2["head_service_key"][2],
        "--registry-locator", str(files2["reg_loc"]), "--out", str(out_hijack), "--allow-overwrite",
    ])
    assert rc == 1 and not out_hijack.exists()


def test_stage5_cas_aborts_when_clock_expires_during_under_lock_verification(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    rt_dir = _init_runtime(tmp_path, world)
    source, _, _, head_loc = _seed_sample_manifest_and_head(world)
    clock_fn = make_sequence_clock_provider([
        ClockInterval(DEFAULT_NOW, DEFAULT_NOW),
        ClockInterval(DEFAULT_NOW, DEFAULT_NOW),
        ClockInterval("2026-09-07T10:06:00Z", "2026-09-07T10:06:00Z"),
    ])
    rt = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=clock_fn, clock_mode="explicit_fixture_interval")
    with pytest.raises(ValueError, match="stale, future, or uncertain|expired"):
        verify_decomposition_head(
            mode="d4-tip", store=world["store"], head_locator=head_loc, source=source, runtime=rt,
            pins=world["pins"], adr_bytes=world["adr_bytes"], inventory_locator=world["inventory"][1],
            advance_cas=True, allow_synthetic_dispositions=True,
        )
    rt.close()
    rt2 = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    assert rt2.read_decomposition_head(world["pins"].decomposition_head_register) == (None, 0)
    rt2.close()


def test_stage5_post_cas_diagnostic_oserror_preserves_published_result(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    rt_dir = _init_runtime(tmp_path, world)
    source, _, _, head_loc = _seed_sample_manifest_and_head(world)

    class _SensorErrorRuntime(LocalFileProtectedRuntime):
        def observe_head_and_clock(self, register: str) -> tuple[dict[str, Any], ClockInterval]:
            raise OSError("transient clock sensor I/O failure")

    rt = _SensorErrorRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    res = verify_decomposition_head(
        mode="d4-tip", store=world["store"], head_locator=head_loc, source=source, runtime=rt,
        pins=world["pins"], adr_bytes=world["adr_bytes"], inventory_locator=world["inventory"][1],
        advance_cas=True, allow_synthetic_dispositions=True,
    )
    rt.close()
    assert res["verification_status"] == "VERIFIED" and res["published"] is True and res["cas_swapped"] is True
    assert res["head_locator"] == head_loc and res["decomposition_floor_epoch"] == 1
    assert res["post_cas_observation"]["status"] == "OBSERVATION_ERROR"
    rt_check = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    assert rt_check.read_decomposition_head(world["pins"].decomposition_head_register) == (head_loc, 1)
    rt_check.close()


def _make_v1_state_with_published_head(tmp_path: Path) -> tuple[dict[str, Any], dict[str, Path], Path, dict[str, Any]]:
    world = build_ephemeral_b2_world(tmp_path, allow_synthetic_dispositions=False)
    files = _write_world_files(tmp_path, world)
    rt_dir = _init_runtime(tmp_path, world, name="v1_rt")
    _, _, _, head_loc = _seed_sample_manifest_and_head(world)
    st_path = rt_dir / "state.json"
    st = loads_strict(st_path.read_text(encoding="utf-8"))
    st.pop("allow_synthetic_dispositions")
    st.pop("key_state_head_epoch")
    st["decomposition_head_locator"] = head_loc
    st["decomposition_floor_epoch"] = 1
    st_path.write_bytes(canonicalize(st))
    st_path.chmod(0o600)
    return world, files, rt_dir, head_loc


def test_v1_state_compatibility_and_upgrade_preserves_published_heads_and_floors(tmp_path: Path) -> None:
    world, files, rt_dir, head_loc = _make_v1_state_with_published_head(tmp_path)
    syn_pins = replace(world["pins"], allow_synthetic_dispositions=True)
    with pytest.raises(ValueError, match="allow_synthetic_dispositions"):
        LocalFileProtectedRuntime(rt_dir, syn_pins, clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    rt_v1 = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    assert rt_v1.read_decomposition_head(world["pins"].decomposition_head_register) == (head_loc, 1)
    rt_v1.close()

    up = upgrade_local_d4_runtime_v1(
        runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"], adr_bytes=world["adr_bytes"],
        clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]),
    )
    assert up["status"] == "UPGRADED_V1" and up["allow_synthetic_dispositions"] is False
    assert up["decomposition_head_locator"] == head_loc and up["decomposition_floor_epoch"] == 1
    persisted = loads_strict((rt_dir / "state.json").read_text(encoding="utf-8"))
    assert persisted["allow_synthetic_dispositions"] is False and persisted["key_state_head_epoch"] == 1

    _, files_cli, rt_cli, head_loc_cli = _make_v1_state_with_published_head(tmp_path / "cli_up")
    proc = _run_cli(
        "init-local-d4-runtime", "--upgrade-v1-state", "--runtime-state-dir", str(rt_cli),
        "--store-root", str(tmp_path / "cli_up" / "cell-objects"),
        "--pins", str(files_cli["pins"]), "--config", str(files_cli["cfg"]),
        "--adr", str(files_cli["adr"]),
        "--checkpoint-locator", str(files_cli["ckpt_loc"]),
        "--head-locator", str(files_cli["head_loc"]),
        "--clock-lower-utc", DEFAULT_NOW, "--clock-upper-utc", DEFAULT_NOW,
    )
    assert proc.returncode == 0, proc.stderr
    cli_out = loads_strict(proc.stdout)
    assert cli_out["status"] == "UPGRADED_V1" and cli_out["decomposition_head_locator"] == head_loc_cli


def test_readonly_d4_tip_rejects_runtime_without_observe_coherent_state_and_clock(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    rt_dir = _init_runtime(tmp_path, world)
    source, _, _, head_loc = _seed_sample_manifest_and_head(world)
    real_rt = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))

    class _NoCoherentSnapRuntime:
        AUTHORITY_MODE = real_rt.AUTHORITY_MODE
        clock_mode = real_rt.clock_mode
        def configuration_bytes(self) -> bytes: return real_rt.configuration_bytes()
        def installation_authority(self) -> str: return real_rt.installation_authority()
        def authenticated_clock(self) -> ClockInterval: return real_rt.authenticated_clock()
        def read_checkpoint(self, reg: str) -> tuple[dict[str, Any], Any]: return real_rt.read_checkpoint(reg)
        def read_head(self, reg: str) -> dict[str, Any]: return real_rt.read_head(reg)
        def read_decomposition_head(self, reg: str) -> tuple[dict[str, Any] | None, int]: return real_rt.read_decomposition_head(reg)
        def observe_head_and_clock(self, reg: str) -> tuple[dict[str, Any], ClockInterval]: return real_rt.observe_head_and_clock(reg)

    with pytest.raises(ValueError, match="observe_coherent_state_and_clock"):
        verify_decomposition_head(
            mode="d4-tip", store=world["store"], head_locator=head_loc, source=source, runtime=_NoCoherentSnapRuntime(),  # type: ignore[arg-type]
            pins=world["pins"], adr_bytes=world["adr_bytes"], inventory_locator=world["inventory"][1],
            advance_cas=False, allow_synthetic_dispositions=True,
        )
    real_rt.close()


def test_mode_chain_without_legacy_repo_rejects_shared_target_conflict(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    src2 = SourceSnapshot({"scripts/a.py": b"x = 1\n", "scripts/b.py": b"y = 2\n"}, {"scripts/a.py": "100644", "scripts/b.py": "100644"})
    inv2 = dec.resolve_inventory(src2)
    ents2 = dec.decision_template(inv2)
    for idx, ent in enumerate(ents2):
        ent.update(system_owner="principal:ronaldo", decision_status="approved", migration_mode="repository_tooling", target_repository="aiconnai/smart-ads", target_layer="repository_tooling", target_path=f"tooling/governance/p{idx}.py", preserved_invariants=["fail_closed"], required_tests=["tests/test_ex.py"])
    man2 = build_decomposition_manifest_envelope(
        src2, {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": inv2, "entries": ents2},
        generated_at=DEFAULT_ISSUED, signer_key_id=world["owner_key"][2], registry_locator=world["registry"][1], allow_synthetic_dispositions=True,
    )
    bad_m = copy.deepcopy(man2)
    for ent in bad_m["entries"]:
        ent["target_path"] = "tooling/governance/shared_conflict.py"
    bad_m["manifest_digest"] = dec.manifest_digest(bad_m)
    _, bad_m_loc = sign_and_put(world["store"], bad_m, world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])
    bad_h = build_decomposition_head_envelope(
        world["store"], active_manifest_locator=bad_m_loc, updated_at_utc=DEFAULT_ISSUED,
        update_kind="genesis", signer_key_id=world["head_service_key"][2], registry_locator=world["registry"][1],
    )
    _, bad_h_loc = sign_and_put(world["store"], bad_h, DECOMPOSITION_HEAD_DOMAIN_PREFIX, world["head_service_key"][0])
    with pytest.raises(ValueError, match="shared target"):
        verify_decomposition_head(mode="chain", store=world["store"], head_locator=bad_h_loc, allow_synthetic_dispositions=True)
    proc = _run_cli("verify-decomposition-head", "--mode", "chain", "--store-root", str(world["store_root"]), "--head-locator", str(_write_json(tmp_path / "bad_h_loc.json", bad_h_loc)), "--allow-synthetic-dispositions")
    assert proc.returncode == 1 and "shared target" in proc.stderr


def test_cli_sign_verify_unhashable_schema_and_ijson_int_and_fifo(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    pub_b64 = base64.b64encode(world["owner_key"][1]).decode("ascii")
    unhash = _write_json(tmp_path / "unhashable_schema.json", {"$schema": ["list", "schema"], "payload": 1, "integrity": {"algorithm": "ed25519", "signature_base64": "AA==", "key_id": "k", "key_registry_snapshot_locator": None}})
    proc_u = _run_cli("verify", "--schema", "key_authorization_registry/v1", "--pubkey-raw-base64", pub_b64, "--in", str(unhash))
    assert proc_u.returncode == 1 and "TypeError" not in proc_u.stderr

    big_env = _write_json(tmp_path / "big_int_env.json", {"$schema": MANIFEST, "huge": 1 << 53})
    for subcmd in (
        ("sign", "--schema", MANIFEST, "--key", str(world["owner_key"][0]), "--in", str(big_env), "--out", str(tmp_path / "big_signed.json")),
        ("verify", "--schema", MANIFEST, "--pubkey-raw-base64", pub_b64, "--in", str(big_env)),
    ):
        proc_b = _run_cli(*subcmd)
        assert proc_b.returncode == 1 and "I-JSON" in proc_b.stderr

    fifo_file = tmp_path / "pipe.json"
    os.mkfifo(fifo_file)
    with pytest.raises(ValueError, match="non-regular"):
        d_fs.read_regular_file_nofollow_bytes(fifo_file, label="fifo")
    fake_hex = "a" * 64
    fifo_obj = world["store_root"] / "sha256" / f"{fake_hex}.json"
    os.mkfifo(fifo_obj)
    nf_store = d_fs.NoFollowStore(world["store_root"])
    fifo_loc = {**world["registry"][1], "artifact_type": MANIFEST, "content_digest": f"sha256:{fake_hex}", "object_ref": f"cell-object:sha256:{fake_hex}"}
    try:
        with pytest.raises(ValueError, match="non-regular"):
            nf_store.get(fifo_loc)
    finally:
        nf_store.close()
