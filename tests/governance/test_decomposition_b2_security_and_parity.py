"""Consolidated security, TOCTOU, clock, NFC, and subprocess wheel cross-parity tests."""
from __future__ import annotations

import base64
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

import pytest

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.application.predecessor_validators import verify_stored_decomposition_tip
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.contracts.scalars import ClosedValidationError

from tools.governance import decomposition as dec, decomposition_fs as d_fs, decomposition_scope as scope, p1
from tools.governance.decomposition_d4_builders import (
    DECOMPOSITION_HEAD_SCHEMA,
    build_artifact_contract_inventory,
    build_key_state_checkpoint,
    verify_d4_bootstrap_envelope,
)
from tools.governance.decomposition_envelope import (
    build_decomposition_manifest_envelope,
    verify_decomposition_manifest_admission,
)
from tools.governance.decomposition_head import DECOMPOSITION_HEAD_DOMAIN_PREFIX, build_decomposition_head_envelope, verify_decomposition_head
from tools.governance.decomposition_local_runtime import (
    B2InstallationPins,
    LocalFileProtectedRuntime,
    advance_d4_key_state,
    init_local_d4_runtime,
)
from tools.governance.decomposition_runtime import CHECKPOINT, HEAD, INVENTORY, MANIFEST, STATE, ClockInterval, Floor
from tools.governance.jcs import canonicalize, loads_strict

from tests.governance._decomposition_b2_fixtures import (
    DEFAULT_ISSUED,
    DEFAULT_NOW,
    DEFAULT_PROOF_UNTIL,
    REPO_ROOT,
    build_ephemeral_b2_world,
    make_sample_source_and_entries,
    make_sequence_clock_provider,
    sign_and_put,
)
from tests.governance.test_decomposition_head_and_b2_cli import _OpenSslStoreP1Verifier


def _run_cli(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    opt = ["-O"] if sys.flags.optimize else []
    return subprocess.run(
        [sys.executable, *opt, "-m", "tools.governance.cli", *args],
        cwd=str(REPO_ROOT), capture_output=True, text=True, env=env,
    )


def _write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonicalize(payload))
    return path


def _sign_put_cli(
    tmp_path: Path, *, tag: str, schema: str, key_pem: Path, unsigned_path: Path, store_root: Path, env: dict[str, str] | None = None
) -> tuple[Path, dict[str, Any]]:
    signed_p = tmp_path / f"{tag}_signed.json"
    p_s = _run_cli("sign", "--schema", schema, "--key", str(key_pem), "--in", str(unsigned_path), "--out", str(signed_p), env=env)
    assert p_s.returncode == 0, p_s.stderr
    p_put = _run_cli("store-put", "--root", str(store_root), "--in", str(signed_p), env=env)
    assert p_put.returncode == 0, p_put.stderr
    loc = loads_strict(p_put.stdout)
    return _write_json(tmp_path / f"{tag}_loc.json", loc), loc


def test_out_dirfd_rejects_dotdot_directory_overwrite_symlink_and_cleans_temps(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    existing_dir = tmp_path / "existing_dir"
    existing_dir.mkdir()
    with pytest.raises(ValueError, match="directory"):
        d_fs.atomic_write_b2_json_out(existing_dir, {"ok": 1}, allow_overwrite=True)
    for bad in (tmp_path / ".." / "escape.json", tmp_path / "sub" / ".." / "escape.json"):
        with pytest.raises(ValueError, match="\\.\\."):
            d_fs.atomic_write_b2_json_out(bad, {"ok": 1}, allow_overwrite=True)
    sym_parent = tmp_path / "sym_parent"
    sym_parent.symlink_to(tmp_path / "existing_dir")
    with pytest.raises(ValueError, match="symlink|invalid"):
        d_fs.atomic_write_b2_json_out(sym_parent / "out.json", {"ok": 1}, allow_overwrite=True)
    out_file = tmp_path / "clean_out.json"
    d_fs.atomic_write_b2_json_out(out_file, {"a": 1}, allow_overwrite=False, store_root=world["store_root"])
    with pytest.raises(ValueError, match="allow-overwrite"):
        d_fs.atomic_write_b2_json_out(out_file, {"a": 2}, allow_overwrite=False, store_root=world["store_root"])
    assert not list(tmp_path.glob(".b2-out.*"))


def test_out_toctou_symlink_protected_containment_and_ancestor_symlinks(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    rt_dir = tmp_path / "runtime-state"
    init_local_d4_runtime(
        runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"], config=world["config"],
        adr_bytes=world["adr_bytes"], checkpoint_locator=world["checkpoint"][1], head_locator=world["head"][1],
        clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]),
    )
    with pytest.raises(ValueError, match="protected"):
        d_fs.atomic_write_b2_json_out(
            world["store_root"] / "sha256" / "leak.json", {"x": 1}, allow_overwrite=True, store_root=world["store_root"]
        )
    with pytest.raises(ValueError, match="protected"):
        d_fs.atomic_write_b2_json_out(rt_dir / "state.json", {"x": 1}, allow_overwrite=True, runtime_state_dir=rt_dir)
    sym_rt = tmp_path / "sym_rt"
    sym_rt.symlink_to(rt_dir)
    with pytest.raises(ValueError, match="symlink|invalid"):
        LocalFileProtectedRuntime(sym_rt, world["pins"])
    with pytest.raises(ValueError, match="\\.\\."):
        d_fs.open_dir_nofollow(f"{sym_rt}/../runtime-state", label="rt")


def test_nfc_strict_id_parity_between_b2_and_wheel(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    source, entries = make_sample_source_and_entries()
    inv = dec.resolve_inventory(source)
    params = {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": inv, "entries": entries}
    m1_u = build_decomposition_manifest_envelope(
        source, params, generated_at=DEFAULT_ISSUED, signer_key_id=world["owner_key"][2],
        registry_locator=world["registry"][1], allow_synthetic_dispositions=True,
    )
    _, m1_loc = sign_and_put(world["store"], m1_u, world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])
    nfd_reason = "caf\u0065\u0301_v2"
    with pytest.raises(ValueError, match="NFC"):
        build_decomposition_manifest_envelope(
            source, params, generated_at=DEFAULT_NOW, signer_key_id=world["owner_key"][2],
            registry_locator=world["registry"][1], store=world["store"],
            supersedes_manifest_locator=m1_loc, correction_reason=nfd_reason, allow_synthetic_dispositions=True,
        )
    bad_m2 = copy.deepcopy(m1_u)
    bad_m2.update(generated_at=DEFAULT_NOW, supersedes_manifest_locator=m1_loc, supersedes_digest=m1_loc["content_digest"], correction_reason=nfd_reason)
    bad_m2["manifest_digest"] = dec.manifest_digest(bad_m2)
    _, bad_m2_loc = sign_and_put(world["store"], bad_m2, world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])
    bad_h2_u = {
        "$schema": DECOMPOSITION_HEAD_SCHEMA, "repository": scope.REPOSITORY, "commit_sha": scope.BASELINE,
        "source_tree_oid": scope.TREE, "scope_digest": canonicalize(inv["inventory_scope"]).decode(),
        "head_epoch": 2, "active_manifest_locator": bad_m2_loc, "active_manifest_digest": bad_m2_loc["content_digest"],
        "previous_head_locator": None, "previous_head_digest": None, "update_kind": "correction",
        "updated_at_utc": DEFAULT_NOW, "integrity": {"key_id": world["head_service_key"][2], "key_registry_snapshot_locator": world["registry"][1]},
    }
    bad_h2_u["scope_digest"] = "sha256:" + __import__("hashlib").sha256(canonicalize(inv["inventory_scope"])).hexdigest()
    _, h1_loc = sign_and_put(world["store"], build_decomposition_head_envelope(
        world["store"], active_manifest_locator=m1_loc, updated_at_utc=DEFAULT_ISSUED, update_kind="genesis",
        signer_key_id=world["head_service_key"][2], registry_locator=world["registry"][1],
    ), DECOMPOSITION_HEAD_DOMAIN_PREFIX, world["head_service_key"][0])
    bad_h2_u.update(previous_head_locator=h1_loc, previous_head_digest=h1_loc["content_digest"])
    _, bad_h2_loc = sign_and_put(world["store"], bad_h2_u, DECOMPOSITION_HEAD_DOMAIN_PREFIX, world["head_service_key"][0])
    with pytest.raises(ValueError, match="NFC"):
        verify_decomposition_head(mode="chain", store=world["store"], head_locator=bad_h2_loc, allow_synthetic_dispositions=True)
    fs_store = FilesystemCellObjectStore(world["store_root"])
    with pytest.raises(ClosedValidationError, match="NFC"):
        verify_stored_decomposition_tip(
            fs_store,
            head_locator=ArtifactLocator.from_dict(bad_h2_loc, expected_type=DECOMPOSITION_HEAD_SCHEMA),
            expected_active_head_locator=ArtifactLocator.from_dict(bad_h2_loc, expected_type=DECOMPOSITION_HEAD_SCHEMA),
            manifest_locator=ArtifactLocator.from_dict(bad_m2_loc, expected_type=MANIFEST),
            expected_manifest_digest=bad_m2_loc["content_digest"],
            signature_verifier=_OpenSslStoreP1Verifier(world["anchor_key"][1]), require_signed=True,
        )


def test_cli_strict_schema_missing_and_cross_domain_spoofing(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    missing_schema = copy.deepcopy(world["checkpoint"][0])
    del missing_schema["$schema"]
    del missing_schema["integrity"]["content_digest"]
    del missing_schema["integrity"]["signature_base64"]
    ms_p = _write_json(tmp_path / "missing_schema.json", missing_schema)
    anchor_pub = base64.b64encode(world["anchor_key"][1]).decode("ascii")
    assert _run_cli("sign", "--schema", CHECKPOINT, "--key", str(world["anchor_key"][0]), "--in", str(ms_p), "--out", str(tmp_path / "x.json")).returncode == 1
    assert _run_cli("verify", "--schema", CHECKPOINT, "--pubkey-raw-base64", anchor_pub, "--in", str(ms_p)).returncode == 1

    protected_env = _write_json(tmp_path / "protected.json", world["checkpoint"][0])
    assert _run_cli("sign", "--schema", "gate2_approval_receipt/v1", "--key", str(world["anchor_key"][0]), "--in", str(protected_env), "--out", str(tmp_path / "x2.json")).returncode == 1
    assert _run_cli("verify", "--schema", "gate2_approval_receipt/v1", "--pubkey-raw-base64", anchor_pub, "--in", str(protected_env)).returncode == 1


def test_clock_skew_rounding_and_under_lock_init_advance_expiry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class _FixedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 9, 7, 10, 0, 1, 500_000, tzinfo=timezone.utc)

    monkeypatch.setattr(d_fs, "datetime", _FixedDatetime)
    fn, mode = d_fs.make_clock_provider(clock_mode="system-utc", max_clock_skew_seconds=5)
    assert mode == "system_utc" and fn() == ClockInterval("2026-09-07T09:59:56Z", "2026-09-07T10:00:07Z")
    for bad_skew in (-1, 86_401, True):
        with pytest.raises(ValueError):
            d_fs.make_clock_provider(clock_mode="system-utc", max_clock_skew_seconds=bad_skew)  # type: ignore[arg-type]

    world = build_ephemeral_b2_world(tmp_path)
    rt_dir = tmp_path / "rt"
    exp_clk = make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW), ClockInterval("2026-09-07T10:06:00Z", "2026-09-07T10:06:00Z")])
    with pytest.raises(ValueError, match="stale"):
        init_local_d4_runtime(
            runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"], config=world["config"],
            adr_bytes=world["adr_bytes"], checkpoint_locator=world["checkpoint"][1], head_locator=world["head"][1],
            clock_provider=exp_clk, clock_mode="explicit_fixture_interval",
        )
    assert not (rt_dir / "state.json").exists()
    init_local_d4_runtime(
        runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"], config=world["config"],
        adr_bytes=world["adr_bytes"], checkpoint_locator=world["checkpoint"][1], head_locator=world["head"][1],
        clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]),
    )
    with pytest.raises(ValueError, match="stale"):
        advance_d4_key_state(
            runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"], adr_bytes=world["adr_bytes"],
            checkpoint_locator=world["checkpoint"][1], head_locator=world["head"][1],
            clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW), ClockInterval("2026-09-07T10:06:00Z", "2026-09-07T10:06:00Z")]),
        )
    rt = LocalFileProtectedRuntime(rt_dir, world["pins"])
    assert rt.read_checkpoint(world["pins"].checkpoint_register)[1].version == "v:1"
    rt.close()
    p_bad_cli = _run_cli(
        "init-local-d4-runtime", "--runtime-state-dir", str(tmp_path / "rt_cli"), "--store-root", str(world["store_root"]),
        "--pins", str(_write_json(tmp_path / "pins.json", world["pins"].to_dict())),
        "--config", str(_write_json(tmp_path / "cfg.json", world["config"])),
        "--adr", str((tmp_path / "adr.md").write_bytes(world["adr_bytes"]) and tmp_path / "adr.md"),
        "--checkpoint-locator", str(_write_json(tmp_path / "ck.json", world["checkpoint"][1])),
        "--head-locator", str(_write_json(tmp_path / "hd.json", world["head"][1])),
        "--clock-lower-utc", DEFAULT_NOW, "--clock-upper-utc", DEFAULT_NOW, "--max-clock-skew-seconds", "1",
    )
    assert p_bad_cli.returncode == 1 and "forbidden" in p_bad_cli.stderr


def test_synthetic_pin_binding_boolean_epochs_ijon_bounds_and_d4_status(tmp_path: Path) -> None:
    world_rat = build_ephemeral_b2_world(tmp_path / "rat", allow_synthetic_dispositions=False)
    assert B2InstallationPins.from_dict({k: v for k, v in world_rat["pins"].to_dict().items() if k != "allow_synthetic_dispositions"}).allow_synthetic_dispositions is False
    rt_dir = tmp_path / "rat_rt"
    init_local_d4_runtime(
        runtime_state_dir=rt_dir, store=world_rat["store"], pins=world_rat["pins"], config=world_rat["config"],
        adr_bytes=world_rat["adr_bytes"], checkpoint_locator=world_rat["checkpoint"][1], head_locator=world_rat["head"][1],
        clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]),
    )
    source, entries = make_sample_source_and_entries()
    m1_u = build_decomposition_manifest_envelope(
        source, {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": dec.resolve_inventory(source), "entries": entries},
        generated_at=DEFAULT_ISSUED, signer_key_id=world_rat["owner_key"][2], registry_locator=world_rat["registry"][1], allow_synthetic_dispositions=True,
    )
    _, m1_loc = sign_and_put(world_rat["store"], m1_u, world_rat["profiles"][MANIFEST]["domain_prefix"], world_rat["owner_key"][0])
    rt_rat = LocalFileProtectedRuntime(rt_dir, world_rat["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    with pytest.raises(ValueError, match="allow_synthetic_dispositions"):
        verify_decomposition_manifest_admission(
            runtime=rt_rat, pins=world_rat["pins"], store=world_rat["store"], source=source, adr_bytes=world_rat["adr_bytes"],
            inventory_locator=world_rat["inventory"][1], manifest_locator=m1_loc, allow_synthetic_dispositions=True,
        )
    with pytest.raises(ValueError, match="authoritative"):
        rt_rat.compare_and_swap(world_rat["pins"].checkpoint_register, Floor(1, world_rat["head"][1]["content_digest"], "v:1"),
                                Floor(9, "sha256:" + "a" * 64, "v:1"), world_rat["pins"].head_register, world_rat["head"][1])
    rt_rat.close()

    no_cfg = verify_d4_bootstrap_envelope(world_rat["inventory"][0], adr_bytes=world_rat["adr_bytes"])
    assert no_cfg["status"] == "SHAPE_AND_KEYS_VALID_NO_TRUST_CONFIG" and no_cfg["signature_verified"] is False
    bad_inv = copy.deepcopy(world_rat["inventory"][0])
    bad_inv["integrity"]["key_registry_snapshot_locator"] = None
    with pytest.raises(ValueError, match="non-null registry locator"):
        verify_d4_bootstrap_envelope(bad_inv, adr_bytes=world_rat["adr_bytes"])

    common = {"trust_anchor_id": world_rat["config"]["trust_anchor_id"], "cell_id": world_rat["config"]["cell_id"],
              "issued_at_utc": DEFAULT_ISSUED, "valid_until_utc": DEFAULT_PROOF_UNTIL, "signer_key_id": world_rat["anchor_key"][2]}
    assert build_key_state_checkpoint({**common, "maximum_age_seconds": d_fs.MAX_JCS_SAFE_INT, "highest_seen_epoch": 0, "head_digest": None})["maximum_age_seconds"] == d_fs.MAX_JCS_SAFE_INT
    for bad_num in (True, d_fs.MAX_JCS_SAFE_INT + 1):
        with pytest.raises(ValueError):
            build_key_state_checkpoint({**common, "maximum_age_seconds": bad_num, "highest_seen_epoch": 0, "head_digest": None})
    with pytest.raises(ValueError):
        build_artifact_contract_inventory({**common, "maximum_age_seconds": 300, "epoch": True, "predecessor_inventory_locator": None, "registry_locator": world_rat["registry"][1]}, adr_bytes=world_rat["adr_bytes"])


def test_stage5_cas_rejects_synthetic_on_ratified_pins_and_bool_state(tmp_path: Path) -> None:
    world_rat = build_ephemeral_b2_world(tmp_path, allow_synthetic_dispositions=False)
    rt_dir = tmp_path / "rat_rt"
    init_local_d4_runtime(
        runtime_state_dir=rt_dir, store=world_rat["store"], pins=world_rat["pins"], config=world_rat["config"],
        adr_bytes=world_rat["adr_bytes"], checkpoint_locator=world_rat["checkpoint"][1], head_locator=world_rat["head"][1],
        clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]),
    )
    source, entries = make_sample_source_and_entries()
    _, m1_loc = sign_and_put(world_rat["store"], build_decomposition_manifest_envelope(
        source, {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": dec.resolve_inventory(source), "entries": entries},
        generated_at=DEFAULT_ISSUED, signer_key_id=world_rat["owner_key"][2], registry_locator=world_rat["registry"][1], allow_synthetic_dispositions=True,
    ), world_rat["profiles"][MANIFEST]["domain_prefix"], world_rat["owner_key"][0])
    _, h1_loc = sign_and_put(world_rat["store"], build_decomposition_head_envelope(
        world_rat["store"], active_manifest_locator=m1_loc, updated_at_utc=DEFAULT_ISSUED, update_kind="genesis",
        signer_key_id=world_rat["head_service_key"][2], registry_locator=world_rat["registry"][1],
    ), DECOMPOSITION_HEAD_DOMAIN_PREFIX, world_rat["head_service_key"][0])
    rt_rat = LocalFileProtectedRuntime(rt_dir, world_rat["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    with pytest.raises(ValueError, match="allow_synthetic_dispositions"):
        verify_decomposition_head(
            mode="d4-tip", store=world_rat["store"], head_locator=h1_loc, source=source, runtime=rt_rat,
            pins=world_rat["pins"], adr_bytes=world_rat["adr_bytes"], inventory_locator=world_rat["inventory"][1],
            advance_cas=True, allow_synthetic_dispositions=True,
        )
    assert rt_rat.read_decomposition_head(world_rat["pins"].decomposition_head_register) == (None, 0)
    rt_rat.close()
    st_path = rt_dir / "state.json"
    st = loads_strict(st_path.read_text(encoding="utf-8"))
    st["floor"]["epoch"] = True
    st_path.write_bytes(canonicalize(st))
    with pytest.raises(ValueError, match="integer"):
        LocalFileProtectedRuntime(rt_dir, world_rat["pins"])


def test_stage5_coherent_snapshot_detects_cas_version_bump(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path, checkpoint_epoch=0)
    rt_dir = tmp_path / "rt"
    init_local_d4_runtime(
        runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"], config=world["config"],
        adr_bytes=world["adr_bytes"], checkpoint_locator=world["checkpoint"][1], head_locator=world["head"][1],
        clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]), pre_bootstrap_floor=True,
    )
    source, entries = make_sample_source_and_entries()
    p = {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": dec.resolve_inventory(source), "entries": entries}
    _, m1_loc = sign_and_put(world["store"], build_decomposition_manifest_envelope(
        source, p, generated_at=DEFAULT_ISSUED, signer_key_id=world["owner_key"][2], registry_locator=world["registry"][1], allow_synthetic_dispositions=True
    ), world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])
    _, h1_loc = sign_and_put(world["store"], build_decomposition_head_envelope(
        world["store"], active_manifest_locator=m1_loc, updated_at_utc=DEFAULT_ISSUED, update_kind="genesis",
        signer_key_id=world["head_service_key"][2], registry_locator=world["registry"][1],
    ), DECOMPOSITION_HEAD_DOMAIN_PREFIX, world["head_service_key"][0])

    class _BumpedVersionRuntime(LocalFileProtectedRuntime):
        def observe_coherent_state_and_clock(self):
            snap = super().observe_coherent_state_and_clock()
            snap["floor"] = Floor(snap["floor"].epoch, snap["floor"].head_digest, "v:99")
            return snap

    rt_bumped = _BumpedVersionRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    with pytest.raises(ValueError, match="CAS version"):
        verify_decomposition_head(
            mode="d4-tip", store=world["store"], head_locator=h1_loc, source=source, runtime=rt_bumped,
            pins=world["pins"], adr_bytes=world["adr_bytes"], inventory_locator=world["inventory"][1], advance_cas=False, allow_synthetic_dispositions=True,
        )
    rt_bumped.close()


def test_stage4_post_cas_rechecks_vanishing_predecessor(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path, checkpoint_epoch=0)
    rt_dir = tmp_path / "rt"
    init_local_d4_runtime(
        runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"], config=world["config"],
        adr_bytes=world["adr_bytes"], checkpoint_locator=world["checkpoint"][1], head_locator=world["head"][1],
        clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]), pre_bootstrap_floor=True,
    )
    source, entries = make_sample_source_and_entries()
    p = {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": dec.resolve_inventory(source), "entries": entries}
    _, m1_loc = sign_and_put(world["store"], build_decomposition_manifest_envelope(
        source, p, generated_at=DEFAULT_ISSUED, signer_key_id=world["owner_key"][2], registry_locator=world["registry"][1], allow_synthetic_dispositions=True
    ), world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])
    _, m2_loc = sign_and_put(world["store"], build_decomposition_manifest_envelope(
        source, p, generated_at=DEFAULT_NOW, signer_key_id=world["owner_key"][2], registry_locator=world["registry"][1],
        store=world["store"], supersedes_manifest_locator=m1_loc, correction_reason="c2", allow_synthetic_dispositions=True
    ), world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])

    class _VanishingPredecessorRuntime(LocalFileProtectedRuntime):
        def compare_and_swap(self, register, expected, new, head_register, expected_head_locator):
            ok = super().compare_and_swap(register, expected, new, head_register, expected_head_locator)
            if ok:
                (world["store_root"] / "sha256" / f"{m1_loc['content_digest'].split(':', 1)[1]}.json").unlink()
            return ok

    rt_van = _VanishingPredecessorRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    with pytest.raises(ValueError, match="cannot open|No such file"):
        verify_decomposition_manifest_admission(
            runtime=rt_van, pins=world["pins"], store=world["store"], source=source, adr_bytes=world["adr_bytes"],
            inventory_locator=world["inventory"][1], manifest_locator=m2_loc, allow_synthetic_dispositions=True,
        )
    assert rt_van.read_checkpoint(world["pins"].checkpoint_register)[1].epoch == 1
    rt_van.close()


def test_chain_mode_without_legacy_repo_rejects_corrupt_coverage_assertion(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    source, entries = make_sample_source_and_entries()
    p = {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": dec.resolve_inventory(source), "entries": entries}
    m1_u = build_decomposition_manifest_envelope(
        source, p, generated_at=DEFAULT_ISSUED, signer_key_id=world["owner_key"][2],
        registry_locator=world["registry"][1], allow_synthetic_dispositions=True,
    )
    _, m1_loc = sign_and_put(world["store"], m1_u, world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])
    h1_u = build_decomposition_head_envelope(
        world["store"], active_manifest_locator=m1_loc, updated_at_utc=DEFAULT_ISSUED,
        update_kind="genesis", signer_key_id=world["head_service_key"][2], registry_locator=world["registry"][1],
    )
    bad_cov_m = copy.deepcopy(m1_u)
    bad_cov_m["coverage_assertion"]["entry_count"] = 999
    bad_cov_m["manifest_digest"] = dec.manifest_digest(bad_cov_m)
    _, bad_cov_loc = sign_and_put(world["store"], bad_cov_m, world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])
    bad_h = copy.deepcopy(h1_u)
    bad_h.update(active_manifest_locator=bad_cov_loc, active_manifest_digest=bad_cov_loc["content_digest"])
    _, bad_h_loc = sign_and_put(world["store"], bad_h, DECOMPOSITION_HEAD_DOMAIN_PREFIX, world["head_service_key"][0])
    with pytest.raises(ValueError, match="coverage_assertion"):
        verify_decomposition_head(mode="chain", store=world["store"], head_locator=bad_h_loc, allow_synthetic_dispositions=True)


def _promote_stage45_step_via_subprocess(
    tmp_path: Path, world: dict[str, Any], files: dict[str, Path], rt_dir: Path, repo: Path,
    *, tag: str, entries: list[dict[str, Any]], inv44: dict[str, Any], generated_at: str,
    update_kind: str, supersedes_p: Path | None, prev_head_p: Path | None, env: dict[str, str],
) -> tuple[Path, Path, dict[str, Any], dict[str, Any], dict[str, Any]]:
    m_p = _write_json(tmp_path / f"{tag}_p.json", {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": inv44, "entries": entries})
    m_u = tmp_path / f"{tag}_u.json"
    b_cmd = ["build-decomposition-manifest-envelope", "--legacy-repo", str(repo), "--params", str(m_p), "--generated-at", generated_at,
             "--signer-key-id", world["owner_key"][2], "--registry-locator", str(files["reg_loc"]), "--store-root", str(world["store_root"]), "--allow-synthetic-dispositions", "--out", str(m_u)]
    if supersedes_p is not None:
        b_cmd.extend(["--supersedes-manifest-locator", str(supersedes_p), "--correction-reason", f"corr_{tag}"])
    assert _run_cli(*b_cmd, env=env).returncode == 0
    m_loc_p, m_loc = _sign_put_cli(tmp_path, tag=tag, schema=MANIFEST, key_pem=world["owner_key"][0], unsigned_path=m_u, store_root=world["store_root"], env=env)
    assert _run_cli("verify-decomposition-admission", "--legacy-repo", str(repo), "--store-root", str(world["store_root"]), "--runtime-state-dir", str(rt_dir), "--pins", str(files["pins"]), "--adr", str(files["adr"]), "--inventory-locator", str(files["inv_loc"]), "--manifest-locator", str(m_loc_p), "--clock-lower-utc", DEFAULT_NOW, "--clock-upper-utc", DEFAULT_NOW, "--allow-synthetic-dispositions", env=env).returncode == 0
    h_u = tmp_path / f"h_{tag}_u.json"
    h_cmd = ["build-decomposition-head", "--store-root", str(world["store_root"]), "--active-manifest-locator", str(m_loc_p), "--updated-at-utc", generated_at, "--update-kind", update_kind, "--signer-key-id", world["head_service_key"][2], "--registry-locator", str(files["reg_loc"]), "--out", str(h_u)]
    if prev_head_p is not None:
        h_cmd.extend(["--previous-head-locator", str(prev_head_p)])
    assert _run_cli(*h_cmd, env=env).returncode == 0
    h_loc_p, h_loc = _sign_put_cli(tmp_path, tag=f"h_{tag}", schema=DECOMPOSITION_HEAD_SCHEMA, key_pem=world["head_service_key"][0], unsigned_path=h_u, store_root=world["store_root"], env=env)
    p_tip = _run_cli("verify-decomposition-head", "--mode", "d4-tip", "--store-root", str(world["store_root"]), "--head-locator", str(h_loc_p), "--legacy-repo", str(repo), "--pins", str(files["pins"]), "--runtime-state-dir", str(rt_dir), "--adr", str(files["adr"]), "--inventory-locator", str(files["inv_loc"]), "--clock-lower-utc", DEFAULT_NOW, "--clock-upper-utc", DEFAULT_NOW, "--advance-cas", "--allow-synthetic-dispositions", env=env)
    assert p_tip.returncode == 0, p_tip.stderr
    return m_loc_p, h_loc_p, m_loc, h_loc, loads_strict(p_tip.stdout)


def test_subprocess_cli_genesis_and_correction_wheel_cross_parity(tmp_path: Path) -> None:
    from tests.governance.test_decomposition_b2_cli import _write_world_files
    from tests.governance.test_decomposition_head_and_b2_cli import _make_44_path_source_and_entries

    world = build_ephemeral_b2_world(tmp_path)
    files = _write_world_files(tmp_path, world)
    source44, entries = _make_44_path_source_and_entries()
    repo = tmp_path / "dummy_repo"
    repo.mkdir()
    patch_dir = tmp_path / "py_patch"
    patch_dir.mkdir()
    (patch_dir / "sitecustomize.py").write_text(
        f"import json, tools.governance.decomposition as dec, tools.governance.decomposition_scope as s\n"
        f"from pathlib import Path\n"
        f"paths = json.loads((Path({str(REPO_ROOT)!r}) / 'tests/governance/fixtures/decomposition_scope_paths.json').read_text())\n"
        f"snap = s.SourceSnapshot({{p: (b'def test_stub():\\n    return 1\\n' if p == dec.SECURITY_PATH else f'# {{p}}\\n'.encode()) for p in paths}}, {{p: '100644' for p in paths}})\n"
        f"s.resolve_scope = lambda _repo, _base=None: snap\n", encoding="utf-8"
    )
    env = {**os.environ, "PYTHONPATH": f"{patch_dir}{os.pathsep}{REPO_ROOT}"}
    rt_dir = tmp_path / "rt_sub"
    assert _run_cli(
        "init-local-d4-runtime", "--runtime-state-dir", str(rt_dir), "--store-root", str(world["store_root"]),
        "--pins", str(files["pins"]), "--config", str(files["cfg"]), "--adr", str(files["adr"]),
        "--checkpoint-locator", str(files["ckpt_loc"]), "--head-locator", str(files["head_loc"]),
        "--clock-lower-utc", DEFAULT_NOW, "--clock-upper-utc", DEFAULT_NOW, env=env,
    ).returncode == 0
    inv44 = dec.resolve_inventory(source44)
    m1_p, h1_p, _, _, _ = _promote_stage45_step_via_subprocess(
        tmp_path, world, files, rt_dir, repo, tag="m1", entries=entries, inv44=inv44,
        generated_at=DEFAULT_ISSUED, update_kind="genesis", supersedes_p=None, prev_head_p=None, env=env,
    )
    entries2 = copy.deepcopy(entries)
    entries2[0]["preserved_invariants"] = ["fail_closed", "sub_corr"]
    _, _, m2_loc, h2_loc, tip2 = _promote_stage45_step_via_subprocess(
        tmp_path, world, files, rt_dir, repo, tag="m2", entries=entries2, inv44=inv44,
        generated_at=DEFAULT_NOW, update_kind="correction", supersedes_p=m1_p, prev_head_p=h1_p, env=env,
    )
    head_dict, man_dict = verify_stored_decomposition_tip(
        FilesystemCellObjectStore(world["store_root"]),
        head_locator=ArtifactLocator.from_dict(h2_loc, expected_type=DECOMPOSITION_HEAD_SCHEMA),
        expected_active_head_locator=ArtifactLocator.from_dict(h2_loc, expected_type=DECOMPOSITION_HEAD_SCHEMA),
        manifest_locator=ArtifactLocator.from_dict(m2_loc, expected_type=MANIFEST),
        expected_manifest_digest=m2_loc["content_digest"],
        signature_verifier=_OpenSslStoreP1Verifier(world["anchor_key"][1]), require_signed=True,
    )
    assert tip2["decomposition_floor_epoch"] == 2 and head_dict["head_epoch"] == 2 and man_dict["manifest_digest"] == tip2["active_manifest_semantic_digest"]
