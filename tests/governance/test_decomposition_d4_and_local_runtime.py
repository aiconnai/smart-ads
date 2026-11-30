"""Tests for D4 envelope builders and dirfd-locked LocalFileProtectedRuntime."""
from __future__ import annotations

import copy
from dataclasses import replace
import multiprocessing
import os
from pathlib import Path
import stat

import pytest

from tools.governance import decomposition as dec, p1
from tools.governance.decomposition_admission import profile_proposals
from tools.governance.decomposition_d4_builders import (
    D4_CLI_P1_DOMAIN_PREFIXES,
    build_artifact_contract_inventory,
    build_current_key_state,
    build_current_key_state_head,
    build_key_state_checkpoint,
    read_store_object_nofollow,
    reject_private_key_fields,
    validate_strict_id,
    validate_utc_second_timestamp,
    verify_d4_bootstrap_envelope,
)
from tools.governance.decomposition_local_runtime import (
    B2InstallationPins,
    LocalFileProtectedRuntime,
    advance_d4_key_state,
    init_local_d4_runtime,
    reject_out_inside_protected_dirs,
)
from tools.governance.decomposition_runtime import (
    CHECKPOINT,
    CONFIG,
    HEAD,
    INVENTORY,
    MANIFEST,
    REGISTRY,
    STATE,
    AdmissionVerifier,
    ClockInterval,
    Floor,
)

from tests.governance._decomposition_b2_fixtures import (
    DEFAULT_ISSUED,
    DEFAULT_NOW,
    DEFAULT_PROOF_UNTIL,
    build_ephemeral_b2_world,
    load_adr_bytes,
    make_sample_source_and_entries,
    make_sequence_clock_provider,
    sign_and_put,
)


def _flock_worker(
    runtime_dir_str: str,
    pins_dict: dict,
    expected_head: dict,
    results_queue: multiprocessing.Queue,
) -> None:
    pins = B2InstallationPins.from_dict(pins_dict)
    clock_fn = make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)])
    rt = LocalFileProtectedRuntime(Path(runtime_dir_str), pins, clock_provider=clock_fn)
    _, floor = rt.read_checkpoint(pins.checkpoint_register)
    new_floor = Floor(floor.epoch, expected_head["content_digest"], floor.version)
    ok = rt.compare_and_swap(
        pins.checkpoint_register, floor, new_floor, pins.head_register, expected_head
    )
    results_queue.put((ok, rt.read_checkpoint(pins.checkpoint_register)[1].version))


def test_d4_domain_prefixes_match_adr_profiles():
    adr_bytes = load_adr_bytes()
    by_schema = {p["schema"]: p["domain_prefix"] for p in profile_proposals(adr_bytes)}
    assert set(D4_CLI_P1_DOMAIN_PREFIXES) == {INVENTORY, CHECKPOINT, STATE, HEAD}
    for schema, prefix in D4_CLI_P1_DOMAIN_PREFIXES.items():
        assert prefix == by_schema[schema]


def test_strict_id_and_utc_second_validators():
    assert validate_utc_second_timestamp("2026-09-07T10:00:00Z") == "2026-09-07T10:00:00Z"
    for bad_ts in ("2026-09-07T10:00:00.123Z", "2026-09-07T10:00:00+00:00", "not-a-ts"):
        with pytest.raises(ValueError):
            validate_utc_second_timestamp(bad_ts)
    assert validate_strict_id("fix_coverage_v1") == "fix_coverage_v1"
    for bad_id in ("", "  ", " lead", "trail ", "a\nb", "a\x00b", "a\x7fb", 123):
        with pytest.raises(ValueError):
            validate_strict_id(bad_id)
    with pytest.raises(ValueError, match="private"):
        reject_private_key_fields({"nested": {"private_key_pem": "secret"}})
    with pytest.raises(ValueError, match="private"):
        reject_private_key_fields({"blob": "-----BEGIN PRIVATE KEY-----"})


def test_d4_builders_emit_unsigned_closed_envelopes_and_verify(tmp_path):
    world = build_ephemeral_b2_world(tmp_path)
    config = world["config"]
    assert set(config) == CONFIG
    assert config["allowed_registry_artifact_types"] == [REGISTRY, INVENTORY]
    assert "integrity" not in config

    inv, inv_loc = world["inventory"]
    ckpt, _ = world["checkpoint"]
    state, state_loc = world["state"]
    head, _ = world["head"]
    assert len(inv["profiles"]) == 116
    assert ckpt["integrity"]["key_registry_snapshot_locator"] is None
    assert state["integrity"]["key_registry_snapshot_locator"] == state["registry_locator"]
    assert head["current_state_digest"] == state_loc["content_digest"]

    inv2_u = build_artifact_contract_inventory(
        {
            "trust_anchor_id": config["trust_anchor_id"], "cell_id": config["cell_id"],
            "issued_at_utc": DEFAULT_NOW, "valid_until_utc": DEFAULT_PROOF_UNTIL,
            "maximum_age_seconds": 300, "epoch": 2,
            "predecessor_inventory_locator": inv_loc,
            "signer_key_id": world["anchor_key"][2],
            "registry_locator": world["registry"][1],
        },
        store=world["store"], adr_bytes=world["adr_bytes"],
    )
    assert "content_digest" not in inv2_u["integrity"]
    assert "signature_base64" not in inv2_u["integrity"]
    inv2, _ = sign_and_put(
        world["store"], inv2_u, world["profiles"][INVENTORY]["domain_prefix"], world["anchor_key"][0]
    )
    for env in (config, inv, inv2, ckpt, state, head):
        verified = verify_d4_bootstrap_envelope(
            env, config=config, store=world["store"], adr_bytes=world["adr_bytes"]
        )
        assert verified["status"] == "VERIFIED"


def test_d4_builders_reject_rule_a_violation_and_store_symlinks(tmp_path):
    world = build_ephemeral_b2_world(tmp_path)
    with pytest.raises(ValueError, match="checkpoint"):
        build_key_state_checkpoint(
            {
                "trust_anchor_id": world["config"]["trust_anchor_id"],
                "cell_id": world["config"]["cell_id"],
                "issued_at_utc": DEFAULT_ISSUED, "valid_until_utc": DEFAULT_PROOF_UNTIL,
                "maximum_age_seconds": 300, "highest_seen_epoch": 0, "head_digest": None,
                "signer_key_id": world["anchor_key"][2],
                "key_registry_snapshot_locator": world["registry"][1],
            }
        )
    inv_loc = world["inventory"][1]
    obj_hex = inv_loc["content_digest"].split(":", 1)[1]
    obj_file = world["store_root"] / "sha256" / f"{obj_hex}.json"
    real_copy = tmp_path / "real_copy.json"
    real_copy.write_bytes(obj_file.read_bytes())
    obj_file.unlink()
    os.symlink(real_copy, obj_file)
    with pytest.raises(ValueError, match="symlink|Too many levels|loop|open"):
        read_store_object_nofollow(world["store"], inv_loc, INVENTORY)


def test_local_runtime_init_stage5_reset_and_out_guard(tmp_path):
    world = build_ephemeral_b2_world(tmp_path)
    rt_dir = tmp_path / "runtime-state"
    clock_fn = make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)])
    init_res = init_local_d4_runtime(
        runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"],
        config=world["config"], adr_bytes=world["adr_bytes"],
        checkpoint_locator=world["checkpoint"][1], head_locator=world["head"][1],
        clock_provider=clock_fn, clock_mode="explicit_fixture_interval",
    )
    assert init_res["authority_mode"] == "local_file_runtime_non_production"
    assert init_res["clock_mode"] == "explicit_fixture_interval"
    assert init_res["decomposition_head_locator"] is None
    assert init_res["decomposition_floor_epoch"] == 0
    assert stat.S_IMODE(os.stat(rt_dir).st_mode) == 0o700

    rt = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=clock_fn)
    assert rt.read_decomposition_head(world["pins"].decomposition_head_register) == (None, 0)
    assert rt.read_checkpoint(world["pins"].checkpoint_register)[1] == Floor(1, world["head"][1]["content_digest"], "v:1")
    with pytest.raises(ValueError):
        init_local_d4_runtime(
            runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"],
            config=world["config"], adr_bytes=world["adr_bytes"],
            checkpoint_locator=world["checkpoint"][1], head_locator=world["head"][1],
            clock_provider=clock_fn,
        )
    reject_out_inside_protected_dirs(tmp_path / "out.json", store_root=world["store_root"], runtime_state_dir=rt_dir)
    for bad_out in (rt_dir / "leak.json", world["store_root"] / "leak.json"):
        with pytest.raises(ValueError, match="protected"):
            reject_out_inside_protected_dirs(bad_out, store_root=world["store_root"], runtime_state_dir=rt_dir)


def test_local_runtime_pins_cas_conflict_and_rollback_rejected(tmp_path):
    world = build_ephemeral_b2_world(tmp_path)
    rt_dir = tmp_path / "runtime-state"
    clock_fn = make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)])
    init_local_d4_runtime(
        runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"],
        config=world["config"], adr_bytes=world["adr_bytes"],
        checkpoint_locator=world["checkpoint"][1], head_locator=world["head"][1],
        clock_provider=clock_fn,
    )
    bad_pins = replace(world["pins"], cell_id="tampered-cell")
    with pytest.raises(ValueError, match="cell_id|pin|mismatch"):
        LocalFileProtectedRuntime(rt_dir, bad_pins, clock_provider=clock_fn)
    rt = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=clock_fn)
    _, floor = rt.read_checkpoint(world["pins"].checkpoint_register)
    assert rt.compare_and_swap(
        world["pins"].checkpoint_register,
        Floor(1, world["head"][1]["content_digest"], "v:999"),
        Floor(1, world["head"][1]["content_digest"], "v:ignored"),
        world["pins"].head_register, world["head"][1],
    ) is False
    with pytest.raises(ValueError, match="rollback"):
        rt.compare_and_swap(
            world["pins"].checkpoint_register, floor, Floor(0, None, floor.version),
            world["pins"].head_register, world["head"][1],
        )


def test_local_runtime_hardlink_and_symlink_rejected(tmp_path):
    world = build_ephemeral_b2_world(tmp_path)
    rt_dir = tmp_path / "runtime-state"
    clock_fn = make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)])
    init_local_d4_runtime(
        runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"],
        config=world["config"], adr_bytes=world["adr_bytes"],
        checkpoint_locator=world["checkpoint"][1], head_locator=world["head"][1],
        clock_provider=clock_fn,
    )
    rt = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=clock_fn)
    hardlink = tmp_path / "state_hardlink.json"
    os.link(rt_dir / "state.json", hardlink)
    with pytest.raises(ValueError, match="nlink|hardlink"):
        rt.read_head(world["pins"].head_register)
    hardlink.unlink()
    sym_dir = tmp_path / "sym-rt"
    os.symlink(rt_dir, sym_dir)
    with pytest.raises(ValueError, match="symlink|Too many levels|loop|open"):
        LocalFileProtectedRuntime(sym_dir, world["pins"], clock_provider=clock_fn)


def test_local_runtime_lock_inode_stability_and_concurrent_flock(tmp_path):
    world = build_ephemeral_b2_world(tmp_path)
    rt_dir = tmp_path / "runtime-state"
    clock_fn = make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)])
    init_local_d4_runtime(
        runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"],
        config=world["config"], adr_bytes=world["adr_bytes"],
        checkpoint_locator=world["checkpoint"][1], head_locator=world["head"][1],
        clock_provider=clock_fn,
    )
    lock_ino_before = os.stat(rt_dir / ".runtime.lock").st_ino
    ctx = multiprocessing.get_context("spawn")
    q: multiprocessing.Queue = ctx.Queue()
    pins_dict = world["pins"].to_dict()
    procs = [ctx.Process(target=_flock_worker, args=(str(rt_dir), pins_dict, world["head"][1], q)) for _ in range(2)]
    for proc in procs:
        proc.start()
    for proc in procs:
        proc.join(timeout=15)
        assert proc.exitcode == 0
    results = [q.get(timeout=5), q.get(timeout=5)]
    assert lock_ino_before == os.stat(rt_dir / ".runtime.lock").st_ino
    assert any(r[0] is True for r in results)
    assert "v:2" in {r[1] for r in results}


def test_admission_verifier_detects_second_sample_clock_expiration(tmp_path):
    world = build_ephemeral_b2_world(tmp_path, checkpoint_epoch=0)
    rt_dir = tmp_path / "runtime-state"
    init_local_d4_runtime(
        runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"],
        config=world["config"], adr_bytes=world["adr_bytes"],
        checkpoint_locator=world["checkpoint"][1], head_locator=world["head"][1],
        clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]),
        pre_bootstrap_floor=True,
    )
    source, entries = make_sample_source_and_entries()
    inv = dec.resolve_inventory(source)
    payload = dec.build_candidate(source, inv, entries, DEFAULT_ISSUED)["payload"]
    man_u = dict(payload, **{"$schema": MANIFEST})
    man_u["manifest_digest"] = dec.manifest_digest(man_u)
    man_u["integrity"] = {"key_id": world["owner_key"][2], "key_registry_snapshot_locator": world["registry"][1]}
    _, man_loc = sign_and_put(world["store"], man_u, world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])
    two_sample = make_sequence_clock_provider([
        ClockInterval(DEFAULT_NOW, DEFAULT_NOW),
        ClockInterval("2026-09-07T10:06:00Z", "2026-09-07T10:06:00Z"),
    ])
    rt = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=two_sample)
    with pytest.raises(ValueError, match="stale"):
        AdmissionVerifier(rt, world["pins"], world["store"], world["adr_bytes"]).verify(
            source, world["inventory"][1], man_loc
        )


def test_advance_d4_key_state_enforces_m2_and_preserves_stage5(tmp_path):
    world = build_ephemeral_b2_world(tmp_path)
    rt_dir = tmp_path / "runtime-state"
    init_local_d4_runtime(
        runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"],
        config=world["config"], adr_bytes=world["adr_bytes"],
        checkpoint_locator=world["checkpoint"][1], head_locator=world["head"][1],
        clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]),
    )
    reg5, _ = world["registry"]
    reg6_u = copy.deepcopy(reg5)
    reg6_u["epoch"] = 6
    reg6_u["issued_at_utc"] = DEFAULT_NOW
    reg6_u["entries"][0]["allowed_actions"] = [a for a in reg6_u["entries"][0]["allowed_actions"] if a["action"] != "unused_action"]
    _, reg6_loc = sign_and_put(world["store"], reg6_u, p1.DOMAIN_PREFIXES["key_authorization_registry/v1"], world["anchor_key"][0])
    common = {
        "trust_anchor_id": world["config"]["trust_anchor_id"], "cell_id": world["config"]["cell_id"],
        "issued_at_utc": DEFAULT_NOW, "valid_until_utc": "2026-09-07T10:10:00Z",
        "maximum_age_seconds": 600, "signer_key_id": world["anchor_key"][2],
    }
    state2_u = build_current_key_state({**common, "epoch": 2, "registry_locator": reg6_loc, "predecessor_state_locator": world["state"][1]}, store=world["store"])
    _, state2_loc = sign_and_put(world["store"], state2_u, world["profiles"][STATE]["domain_prefix"], world["anchor_key"][0])
    head2_u = build_current_key_state_head({**common, "epoch": 2, "current_state_locator": state2_loc, "predecessor_head_locator": world["head"][1]}, store=world["store"])
    _, head2_loc = sign_and_put(world["store"], head2_u, world["profiles"][HEAD]["domain_prefix"], world["anchor_key"][0])
    ckpt2_u = build_key_state_checkpoint({**common, "highest_seen_epoch": 2, "head_digest": head2_loc["content_digest"]})
    _, ckpt2_loc = sign_and_put(world["store"], ckpt2_u, world["profiles"][CHECKPOINT]["domain_prefix"], world["anchor_key"][0])
    adv = advance_d4_key_state(
        runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"], adr_bytes=world["adr_bytes"],
        checkpoint_locator=ckpt2_loc, head_locator=head2_loc,
        clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]),
    )
    assert adv["authority_mode"] == "local_file_runtime_non_production"
    assert adv["floor"]["epoch"] == 2
    assert adv["decomposition_head_locator"] is None
    assert adv["decomposition_floor_epoch"] == 0
