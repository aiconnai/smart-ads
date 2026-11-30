"""Tests for Step-4 signable decomposition_manifest/v1 envelope and D4 admission."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from tools.governance import cli, decomposition as dec, decomposition_scope as scope, p1
from tools.governance.decomposition_envelope import (
    build_decomposition_manifest_envelope,
    verify_decomposition_manifest_admission,
    verify_decomposition_manifest_chain_and_d4,
)
from tools.governance.decomposition_local_runtime import (
    LocalFileProtectedRuntime,
    advance_d4_key_state,
    init_local_d4_runtime,
)
from tools.governance.decomposition_runtime import CHECKPOINT, HEAD, MANIFEST, STATE, ClockInterval, Floor
from tools.governance.jcs import canonicalize
from tools.governance.locator import digest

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


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def _init_runtime(tmp_path: Path, world: dict, *, clock_intervals=None, pre_bootstrap: bool = False) -> Path:
    rt_dir = tmp_path / "runtime-state"
    intervals = clock_intervals or [ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]
    init_local_d4_runtime(
        runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"],
        config=world["config"], adr_bytes=world["adr_bytes"],
        checkpoint_locator=world["checkpoint"][1], head_locator=world["head"][1],
        clock_provider=make_sequence_clock_provider(intervals),
        clock_mode="explicit_fixture_interval", pre_bootstrap_floor=pre_bootstrap,
    )
    return rt_dir


def _build_and_sign_manifest(
    world: dict, source: scope.SourceSnapshot, entries: list[dict], *, generated_at: str,
    supersedes_loc: dict | None = None, correction_reason: str | None = None, reg_loc: dict | None = None,
    allow_synthetic: bool = True, governance_root: Path = REPO_ROOT, ratified_override: dict | None = None,
) -> tuple[dict, dict]:
    params = {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": dec.resolve_inventory(source), "entries": entries}
    env = build_decomposition_manifest_envelope(
        source, params, generated_at=generated_at, signer_key_id=world["owner_key"][2],
        registry_locator=reg_loc or world["registry"][1], store=world["store"],
        supersedes_manifest_locator=supersedes_loc, correction_reason=correction_reason,
        allow_synthetic_dispositions=allow_synthetic, governance_root=governance_root,
        ratified_dispositions_override=ratified_override,
    )
    return sign_and_put(world["store"], env, world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])


_ADR_9_2_REF = {
    "repository": "aiconnai/smart-ads",
    "commit_sha": "a3f19ef668748c64c5c679710c231426c5e05f6a",
    "path": "docs/adr/ADR-0001-smart-ads-read-gateway.md",
    "file_content_sha256": "sha256:239b53e0af44c176b78c363dc271c9fd882910bd4ab2ffb6844cb8fb2458640e",
    "section": "9.2",
}


def _compliant_entry_for_item(item: dict) -> dict:
    path = item["source_path"]
    group = dec.path_routing_group(path)
    base = {
        "inventory_id": item["inventory_id"], "system_id": path, "system_owner": "principal:ronaldo",
        "target_selector": None, "deferral_authority_ref": None, "rejection_reason": None,
        "compatibility_surface": [], "blocking_defects": [],
    }
    if group in ("pinna-write-plane", "google-canary", "funnel"):
        mode = dec.GROUP_MODES[group]
        return {**base, "decision_status": "deferred", "migration_mode": mode, "target_repository": scope.REPOSITORY,
                "target_layer": None, "target_path": None, "deferral_authority_ref": dict(_ADR_9_2_REF),
                "preserved_invariants": ["deferred"], "required_tests": []}
    if group in ("ledger-controller", "disablement-governance"):
        return {**base, "decision_status": "approved", "migration_mode": "legacy_governance_only",
                "target_repository": scope.REPOSITORY, "target_layer": "legacy_governance", "target_path": path,
                "preserved_invariants": ["retained"], "required_tests": ["tests/test_stub.py"]}
    return {**base, "decision_status": "approved", "migration_mode": "repository_tooling",
            "target_repository": "aiconnai/smart-ads", "target_layer": "repository_tooling",
            "target_path": f"tooling/governance/{item['inventory_id'].split(':')[1][:12]}.py",
            "preserved_invariants": ["fail_closed"], "required_tests": ["tests/test_stub.py"]}


def _make_ratified_44_path_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[scope.SourceSnapshot, list[dict], Path]:
    repo = tmp_path / "legacy_44"
    repo.mkdir()
    for cmd in (["init", "-q"], ["config", "user.name", "fixture"], ["config", "user.email", "f@example.invalid"], ["config", "commit.gpgsign", "false"]):
        _git(repo, *cmd)
    paths = json.loads((REPO_ROOT / "tests/governance/fixtures/decomposition_scope_paths.json").read_text(encoding="utf-8"))
    for rel in paths:
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"def test_stub():\n    return 1\n" if rel == dec.SECURITY_PATH else b"fixture\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "baseline")
    monkeypatch.setattr(scope, "BASELINE", _git(repo, "rev-parse", "HEAD"))
    monkeypatch.setattr(scope, "TREE", _git(repo, "rev-parse", "HEAD^{tree}"))
    source = scope.resolve_scope(repo, scope.BASELINE)
    inv = dec.resolve_inventory(source)
    entries = [_compliant_entry_for_item(item) for item in inv["items"]]
    gov_root = tmp_path / "gov_root"
    shutil.copytree(REPO_ROOT / "docs", gov_root / "docs")
    (gov_root / "docs/governance/decomposition/ratification/dispositions.ratified.json").write_text(
        json.dumps({"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": inv, "entries": entries}), encoding="utf-8"
    )
    return source, entries, gov_root


def test_build_envelope_three_digests_and_immutable_correction_chain(tmp_path):
    world = build_ephemeral_b2_world(tmp_path)
    source, entries = make_sample_source_and_entries()
    inv = dec.resolve_inventory(source)
    params = {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": inv, "entries": entries}

    unsigned = build_decomposition_manifest_envelope(
        source, params, generated_at=DEFAULT_ISSUED, signer_key_id=world["owner_key"][2],
        registry_locator=world["registry"][1], allow_synthetic_dispositions=True,
    )
    assert unsigned["$schema"] == MANIFEST
    assert unsigned["supersedes_manifest_locator"] is None
    assert unsigned["supersedes_digest"] is None
    assert unsigned["correction_reason"] is None
    assert "content_digest" not in unsigned["integrity"]
    assert "signature_base64" not in unsigned["integrity"]

    man1, man1_loc = sign_and_put(world["store"], unsigned, world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])
    assert len({man1["manifest_digest"], man1["integrity"]["content_digest"], man1_loc["content_digest"]}) == 3
    assert dec.manifest_digest(man1) == man1["manifest_digest"]

    entries2 = copy.deepcopy(entries)
    entries2[0]["preserved_invariants"] = ["fail_closed", "no_symlinks"]
    man2, man2_loc = _build_and_sign_manifest(
        world, source, entries2, generated_at=DEFAULT_NOW, supersedes_loc=man1_loc, correction_reason="fix_invariants_v2",
    )
    entries3 = copy.deepcopy(entries2)
    entries3[0]["target_path"] = "tooling/governance/example_v3.py"
    man3, man3_loc = _build_and_sign_manifest(
        world, source, entries3, generated_at="2026-09-07T10:00:02Z", supersedes_loc=man2_loc, correction_reason="fix_target_v3",
    )
    assert man2["supersedes_digest"] == man1_loc["content_digest"]
    assert man3["supersedes_digest"] == man2_loc["content_digest"]
    assert man3_loc != man2_loc


def test_build_envelope_rejects_bad_timestamps_strict_id_and_private_keys(tmp_path):
    world = build_ephemeral_b2_world(tmp_path)
    source, entries = make_sample_source_and_entries()
    inv = dec.resolve_inventory(source)
    params = {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": inv, "entries": entries}

    for bad_ts in ("2026-09-07T10:00:00.5Z", "2026-09-07T10:00:00+00:00"):
        with pytest.raises(ValueError):
            build_decomposition_manifest_envelope(
                source, params, generated_at=bad_ts, signer_key_id=world["owner_key"][2],
                registry_locator=world["registry"][1], allow_synthetic_dispositions=True,
            )
    bad_params = dict(params, private_key_pem="-----BEGIN PRIVATE KEY-----")
    with pytest.raises(ValueError, match="private"):
        build_decomposition_manifest_envelope(
            source, bad_params, generated_at=DEFAULT_ISSUED, signer_key_id=world["owner_key"][2],
            registry_locator=world["registry"][1], allow_synthetic_dispositions=True,
        )
    _, man1_loc = _build_and_sign_manifest(world, source, entries, generated_at=DEFAULT_ISSUED)
    for bad_reason in ("", " bad", "bad ", "bad\nid", "bad\x7fid"):
        with pytest.raises(ValueError):
            build_decomposition_manifest_envelope(
                source, params, generated_at=DEFAULT_NOW, signer_key_id=world["owner_key"][2],
                registry_locator=world["registry"][1], store=world["store"],
                supersedes_manifest_locator=man1_loc, correction_reason=bad_reason, allow_synthetic_dispositions=True,
            )


def test_ratified_dispositions_parity_and_synthetic_opt_in(tmp_path, monkeypatch):
    from tools.governance.decomposition_manifest_chain import check_ratified_parity, load_ratified_dispositions

    ratified = load_ratified_dispositions(REPO_ROOT)
    items = {i["inventory_id"]: i for i in ratified["inventory"]["items"]}
    assert len(ratified["entries"]) == 122 and len(items) == 122
    for entry in ratified["entries"]:
        dec.validate_entry(entry, items[entry["inventory_id"]])
    check_ratified_parity(ratified["inventory"], ratified["entries"], is_genesis=True, governance_root=REPO_ROOT)

    world = build_ephemeral_b2_world(tmp_path)
    syn_source, syn_entries = make_sample_source_and_entries()
    syn_params = {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": dec.resolve_inventory(syn_source), "entries": syn_entries}
    with pytest.raises(ValueError, match="ratified"):
        build_decomposition_manifest_envelope(
            syn_source, syn_params, generated_at=DEFAULT_ISSUED, signer_key_id=world["owner_key"][2],
            registry_locator=world["registry"][1], allow_synthetic_dispositions=False,
        )

    source44, entries44, gov_root = _make_ratified_44_path_fixture(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="digest|mismatch"):
        load_ratified_dispositions(gov_root)
    rat_override = {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": dec.resolve_inventory(source44), "entries": entries44}
    with pytest.raises(ValueError, match="allow_synthetic_dispositions=True"):
        load_ratified_dispositions(REPO_ROOT, ratified_dispositions_override=rat_override, allow_synthetic_dispositions=False)

    rt_dir = _init_runtime(tmp_path, world)
    altered = copy.deepcopy(entries44)
    idx = next(i for i, e in enumerate(altered) if e["decision_status"] == "approved")
    altered[idx]["preserved_invariants"] = [*altered[idx]["preserved_invariants"], "tampered"]
    with pytest.raises(ValueError, match="ratified"):
        _build_and_sign_manifest(world, source44, altered, generated_at=DEFAULT_ISSUED, allow_synthetic=True, ratified_override=rat_override)

    _, man_loc = _build_and_sign_manifest(world, source44, entries44, generated_at=DEFAULT_ISSUED, allow_synthetic=True, ratified_override=rat_override)
    rt = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    res = verify_decomposition_manifest_admission(
        runtime=rt, pins=world["pins"], store=world["store"], source=source44, adr_bytes=world["adr_bytes"],
        inventory_locator=world["inventory"][1], manifest_locator=man_loc, allow_synthetic_dispositions=True,
        ratified_dispositions_override=rat_override,
    )
    assert res["verification_status"] == "VERIFIED" and res["dispositions_mode"] == "synthetic_non_authoritative"


def test_admission_genesis_and_correction_chain_with_m2_action_withdrawal(tmp_path):
    world = build_ephemeral_b2_world(tmp_path, checkpoint_epoch=0)
    rt_dir = _init_runtime(tmp_path, world, pre_bootstrap=True)
    source, entries = make_sample_source_and_entries()
    _, man1_loc = _build_and_sign_manifest(world, source, entries, generated_at=DEFAULT_ISSUED)

    # Advance D4 registry to epoch 6 withdrawing only the unused action (M2 permits this).
    reg5, _ = world["registry"]
    reg6_u = copy.deepcopy(reg5)
    reg6_u["epoch"] = 6
    reg6_u["entries"][0]["allowed_actions"] = [a for a in reg6_u["entries"][0]["allowed_actions"] if a["action"] != "unused_action"]
    _, reg6_loc = sign_and_put(world["store"], reg6_u, p1.DOMAIN_PREFIXES["key_authorization_registry/v1"], world["anchor_key"][0])
    from tools.governance.decomposition_d4_builders import build_current_key_state, build_current_key_state_head, build_key_state_checkpoint
    common = {"trust_anchor_id": world["config"]["trust_anchor_id"], "cell_id": world["config"]["cell_id"], "issued_at_utc": DEFAULT_NOW, "valid_until_utc": "2026-09-07T10:10:00Z", "maximum_age_seconds": 600, "signer_key_id": world["anchor_key"][2]}
    _, st2_loc = sign_and_put(world["store"], build_current_key_state({**common, "epoch": 2, "registry_locator": reg6_loc, "predecessor_state_locator": world["state"][1]}, store=world["store"]), world["profiles"][STATE]["domain_prefix"], world["anchor_key"][0])
    _, hd2_loc = sign_and_put(world["store"], build_current_key_state_head({**common, "epoch": 2, "current_state_locator": st2_loc, "predecessor_head_locator": world["head"][1]}, store=world["store"]), world["profiles"][HEAD]["domain_prefix"], world["anchor_key"][0])
    _, ckpt2_loc = sign_and_put(world["store"], build_key_state_checkpoint({**common, "highest_seen_epoch": 2, "head_digest": hd2_loc["content_digest"]}), world["profiles"][CHECKPOINT]["domain_prefix"], world["anchor_key"][0])
    advance_d4_key_state(runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"], adr_bytes=world["adr_bytes"], checkpoint_locator=ckpt2_loc, head_locator=hd2_loc, clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))

    entries2 = copy.deepcopy(entries)
    entries2[0]["preserved_invariants"] = ["fail_closed", "m2_verified"]
    _, man2_loc = _build_and_sign_manifest(world, source, entries2, generated_at=DEFAULT_NOW, supersedes_loc=man1_loc, correction_reason="m2_correction_v1", reg_loc=reg6_loc)

    rt = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval("2026-09-07T10:00:05Z", "2026-09-07T10:00:05Z")]))
    chain_only = verify_decomposition_manifest_chain_and_d4(
        runtime=rt, pins=world["pins"], store=world["store"], source=source, adr_bytes=world["adr_bytes"],
        inventory_locator=world["inventory"][1], manifest_locator=man2_loc, allow_synthetic_dispositions=True,
    )
    assert len(chain_only["manifest_chain"]) == 2
    assert rt.read_checkpoint(world["pins"].checkpoint_register)[1].epoch == 2

    res = verify_decomposition_manifest_admission(
        runtime=rt, pins=world["pins"], store=world["store"], source=source, adr_bytes=world["adr_bytes"],
        inventory_locator=world["inventory"][1], manifest_locator=man2_loc, allow_synthetic_dispositions=True,
    )
    assert res["verification_status"] == "VERIFIED"
    assert res["dispositions_mode"] == "synthetic_non_authoritative"
    assert res["manifest_chain_length"] == 2
    assert res["update_kind"] == "correction"
    assert res["effect_authorized"] is False
    assert res["historical_prerequisites"] == "PASS"


def test_admission_rejects_sibling_registry_and_required_action_withdrawal_and_revocation(tmp_path):
    world = build_ephemeral_b2_world(tmp_path)
    rt_dir = _init_runtime(tmp_path, world)
    source, entries = make_sample_source_and_entries()

    # Sibling/fork registry at epoch 5 (same epoch, valid anchor signature, different bytes)
    reg5_fork = copy.deepcopy(world["registry"][0])
    reg5_fork["issued_at_utc"] = "2026-09-07T09:59:59Z"
    _, reg5_fork_loc = sign_and_put(world["store"], reg5_fork, p1.DOMAIN_PREFIXES["key_authorization_registry/v1"], world["anchor_key"][0])
    _, man_fork_loc = _build_and_sign_manifest(world, source, entries, generated_at=DEFAULT_ISSUED, reg_loc=reg5_fork_loc)
    rt = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    with pytest.raises(ValueError, match="chain_registries_by_epoch|fork|canonical"):
        verify_decomposition_manifest_admission(
            runtime=rt, pins=world["pins"], store=world["store"], source=source, adr_bytes=world["adr_bytes"],
            inventory_locator=world["inventory"][1], manifest_locator=man_fork_loc, allow_synthetic_dispositions=True,
        )

    # Required action withdrawn OR owner revoked in epoch 6 -> fail closed
    for mode in ("withdraw_owner_action", "revoke_owner"):
        sub_tmp = tmp_path / mode
        w2 = build_ephemeral_b2_world(sub_tmp)
        rt2_dir = _init_runtime(sub_tmp, w2)
        _, man_ok = _build_and_sign_manifest(w2, source, entries, generated_at=DEFAULT_ISSUED)
        reg6 = copy.deepcopy(w2["registry"][0])
        reg6["epoch"] = 6
        if mode == "withdraw_owner_action":
            reg6["entries"][1]["allowed_actions"] = []
        else:
            reg6["entries"][1]["lifecycle_state"] = "revoked"
        _, reg6_loc = sign_and_put(w2["store"], reg6, p1.DOMAIN_PREFIXES["key_authorization_registry/v1"], w2["anchor_key"][0])
        from tools.governance.decomposition_d4_builders import build_current_key_state, build_current_key_state_head, build_key_state_checkpoint
        common = {"trust_anchor_id": w2["config"]["trust_anchor_id"], "cell_id": w2["config"]["cell_id"], "issued_at_utc": DEFAULT_NOW, "valid_until_utc": "2026-09-07T10:10:00Z", "maximum_age_seconds": 600, "signer_key_id": w2["anchor_key"][2]}
        _, st2_loc = sign_and_put(w2["store"], build_current_key_state({**common, "epoch": 2, "registry_locator": reg6_loc, "predecessor_state_locator": w2["state"][1]}, store=w2["store"]), w2["profiles"][STATE]["domain_prefix"], w2["anchor_key"][0])
        _, hd2_loc = sign_and_put(w2["store"], build_current_key_state_head({**common, "epoch": 2, "current_state_locator": st2_loc, "predecessor_head_locator": w2["head"][1]}, store=w2["store"]), w2["profiles"][HEAD]["domain_prefix"], w2["anchor_key"][0])
        _, ckpt2_loc = sign_and_put(w2["store"], build_key_state_checkpoint({**common, "highest_seen_epoch": 2, "head_digest": hd2_loc["content_digest"]}), w2["profiles"][CHECKPOINT]["domain_prefix"], w2["anchor_key"][0])
        advance_d4_key_state(runtime_state_dir=rt2_dir, store=w2["store"], pins=w2["pins"], adr_bytes=w2["adr_bytes"], checkpoint_locator=ckpt2_loc, head_locator=hd2_loc, clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
        rt2 = LocalFileProtectedRuntime(rt2_dir, w2["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
        with pytest.raises(ValueError, match="withdrawn|revoked|action"):
            verify_decomposition_manifest_admission(
                runtime=rt2, pins=w2["pins"], store=w2["store"], source=source, adr_bytes=w2["adr_bytes"],
                inventory_locator=w2["inventory"][1], manifest_locator=man_ok, allow_synthetic_dispositions=True,
            )


def test_admission_rejects_non_increasing_time_scope_drift_and_pending_defects(tmp_path, monkeypatch):
    world = build_ephemeral_b2_world(tmp_path, checkpoint_epoch=0)
    rt_dir = _init_runtime(tmp_path, world, pre_bootstrap=True)
    source, entries = make_sample_source_and_entries()
    _, man1_loc = _build_and_sign_manifest(world, source, entries, generated_at=DEFAULT_NOW)
    entries2 = copy.deepcopy(entries)
    entries2[0]["preserved_invariants"] = ["fail_closed", "v2"]
    inv = dec.resolve_inventory(source)
    man_same_t = {
        "$schema": MANIFEST, "generated_at": DEFAULT_NOW, "supersedes_manifest_locator": man1_loc,
        "supersedes_digest": man1_loc["content_digest"], "correction_reason": "non_increasing",
        "source_inventory": inv, "coverage_assertion": dec.build_candidate(source, inv, entries2, DEFAULT_NOW)["payload"]["coverage_assertion"],
        "entries": entries2, "integrity": {"key_id": world["owner_key"][2], "key_registry_snapshot_locator": world["registry"][1]},
    }
    man_same_t["manifest_digest"] = dec.manifest_digest(man_same_t)
    _, man_same_t_loc = sign_and_put(world["store"], man_same_t, world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])
    rt = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval("2026-09-07T10:00:05Z", "2026-09-07T10:00:05Z")]))
    with pytest.raises(ValueError, match="generated_at|increase"):
        verify_decomposition_manifest_admission(
            runtime=rt, pins=world["pins"], store=world["store"], source=source, adr_bytes=world["adr_bytes"],
            inventory_locator=world["inventory"][1], manifest_locator=man_same_t_loc, allow_synthetic_dispositions=True,
        )
    # Build drift manifest under altered TREE, then restore TREE and test admission fails closed on scope drift
    orig_tree = scope.TREE
    monkeypatch.setattr(scope, "TREE", "a" * 40)
    _, man_old_scope_loc = _build_and_sign_manifest(world, source, entries, generated_at=DEFAULT_ISSUED)
    monkeypatch.setattr(scope, "TREE", orig_tree)
    man_drift = copy.deepcopy(man_same_t)
    man_drift.update(generated_at="2026-09-07T10:00:02Z", supersedes_manifest_locator=man_old_scope_loc, supersedes_digest=man_old_scope_loc["content_digest"])
    man_drift["manifest_digest"] = dec.manifest_digest(man_drift)
    _, man_drift_loc = sign_and_put(world["store"], man_drift, world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])
    with pytest.raises(ValueError, match="inventory_scope|scope|inventory"):
        verify_decomposition_manifest_admission(
            runtime=rt, pins=world["pins"], store=world["store"], source=source, adr_bytes=world["adr_bytes"],
            inventory_locator=world["inventory"][1], manifest_locator=man_drift_loc, allow_synthetic_dispositions=True,
        )
    pending = copy.deepcopy(entries)
    pending[0]["decision_status"] = None
    with pytest.raises(ValueError, match="pending|STRUCTURALLY_VALID"):
        _build_and_sign_manifest(world, source, pending, generated_at=DEFAULT_ISSUED)


def test_admission_rejects_supersedes_cycle_and_second_sample_clock_expiry(tmp_path):
    from tools.governance.decomposition_d4_builders import NoFollowStore
    from tools.governance.locator import Store

    world = build_ephemeral_b2_world(tmp_path, checkpoint_epoch=0)
    rt_dir = _init_runtime(tmp_path, world, pre_bootstrap=True)
    source, entries = make_sample_source_and_entries()
    man1, man1_loc = _build_and_sign_manifest(world, source, entries, generated_at=DEFAULT_ISSUED)
    entries2 = copy.deepcopy(entries)
    entries2[0]["preserved_invariants"] = ["fail_closed", "v2"]
    man2, man2_loc = _build_and_sign_manifest(world, source, entries2, generated_at=DEFAULT_NOW, supersedes_loc=man1_loc, correction_reason="v2")

    class _CyclicStore(Store):
        def get(self, locator, expected_type=None):
            obj = NoFollowStore(self.root).get(locator, expected_type=expected_type)
            if canonicalize(locator) == canonicalize(man1_loc):
                obj["supersedes_manifest_locator"] = copy.deepcopy(man2_loc)
                obj["supersedes_digest"] = man2_loc["content_digest"]
                obj["correction_reason"] = "loop"
                obj["manifest_digest"] = dec.manifest_digest(obj)
                return p1.sign_envelope(obj, world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])
            return obj

    rt_ok = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    with pytest.raises(ValueError, match="cycle"):
        verify_decomposition_manifest_admission(
            runtime=rt_ok, pins=world["pins"], store=_CyclicStore(world["store_root"]), source=source, adr_bytes=world["adr_bytes"],
            inventory_locator=world["inventory"][1], manifest_locator=man2_loc, allow_synthetic_dispositions=True,
        )
    rt_exp = LocalFileProtectedRuntime(
        rt_dir, world["pins"],
        clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW), ClockInterval("2026-09-07T10:06:00Z", "2026-09-07T10:06:00Z")]),
    )
    with pytest.raises(ValueError, match="stale"):
        verify_decomposition_manifest_admission(
            runtime=rt_exp, pins=world["pins"], store=world["store"], source=source, adr_bytes=world["adr_bytes"],
            inventory_locator=world["inventory"][1], manifest_locator=man2_loc, allow_synthetic_dispositions=True,
        )


def test_admission_rejects_lower_floor_and_tampered_step2_prerequisite(tmp_path):
    world = build_ephemeral_b2_world(tmp_path)
    rt_dir = _init_runtime(tmp_path, world)
    source, entries = make_sample_source_and_entries()
    _, man1_loc = _build_and_sign_manifest(world, source, entries, generated_at=DEFAULT_ISSUED)

    # Tamper runtime floor epoch higher than head (simulated rollback)
    state_file = rt_dir / "state.json"
    st = json.loads(state_file.read_text(encoding="utf-8"))
    st["floor"]["epoch"] = 9
    state_file.write_bytes(canonicalize(st))
    rt = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    with pytest.raises(ValueError, match="rollback"):
        verify_decomposition_manifest_admission(
            runtime=rt, pins=world["pins"], store=world["store"], source=source, adr_bytes=world["adr_bytes"],
            inventory_locator=world["inventory"][1], manifest_locator=man1_loc, allow_synthetic_dispositions=True,
        )

    # Restore floor and tamper Step-2 locator in copied governance_root
    st["floor"]["epoch"] = 1
    state_file.write_bytes(canonicalize(st))
    gov_root = tmp_path / "tampered_gov"
    shutil.copytree(REPO_ROOT / "docs", gov_root / "docs")
    step2_out = gov_root / "docs/governance/legacy-step2/params/legacy_step2_store_put.out"
    step2_loc = json.loads(step2_out.read_text(encoding="utf-8"))
    step2_loc["content_digest"] = "sha256:" + "0" * 64
    step2_out.write_text(json.dumps(step2_loc), encoding="utf-8")
    with pytest.raises(ValueError, match="step2|Step-2|digest|mismatch"):
        verify_decomposition_manifest_admission(
            runtime=rt, pins=world["pins"], store=world["store"], source=source, adr_bytes=world["adr_bytes"],
            inventory_locator=world["inventory"][1], manifest_locator=man1_loc, allow_synthetic_dispositions=True,
            governance_root=gov_root,
        )


def test_draft_decomposition_build_and_verify_non_regression(tmp_path, monkeypatch, capsys):
    repo = tmp_path / "legacy_draft"
    repo.mkdir()
    for cmd in (["init", "-q"], ["config", "user.name", "fixture"], ["config", "user.email", "f@example.invalid"], ["config", "commit.gpgsign", "false"]):
        _git(repo, *cmd)
    paths = json.loads((REPO_ROOT / "tests/governance/fixtures/decomposition_scope_paths.json").read_text(encoding="utf-8"))
    for rel in paths:
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"def test_stub():\n    return 1\n" if rel == dec.SECURITY_PATH else b"fixture\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "draft baseline")
    monkeypatch.setattr(scope, "BASELINE", _git(repo, "rev-parse", "HEAD"))
    monkeypatch.setattr(scope, "TREE", _git(repo, "rev-parse", "HEAD^{tree}"))

    inv_out, cand_out = tmp_path / "inv.json", tmp_path / "cand.json"
    assert cli.main(["resolve-decomposition-inventory", "--legacy-repo", str(repo), "--out", str(inv_out)]) == 0
    capsys.readouterr()
    assert cli.main(["build-decomposition-manifest", "--legacy-repo", str(repo), "--params", str(inv_out), "--generated-at", DEFAULT_ISSUED, "--out", str(cand_out)]) == 0
    build_meta = json.loads(capsys.readouterr().out)
    assert build_meta["validation_status"] == "INCOMPLETE"
    assert build_meta["signable"] is False
    assert cli.main(["verify-decomposition-manifest", "--legacy-repo", str(repo), "--in", str(cand_out)]) == 5
    ver_meta = json.loads(capsys.readouterr().out)
    assert ver_meta["validation_status"] == "INCOMPLETE"
    assert ver_meta["signable"] is False


def test_closed_integrity_fields_and_non_mapping_locators_rejected(tmp_path):
    from tools.governance.decomposition_local_runtime import verify_d4_key_state_chain

    world = build_ephemeral_b2_world(tmp_path)
    rt_dir = _init_runtime(tmp_path, world)
    source, entries = make_sample_source_and_entries()
    man_ok, man_loc = _build_and_sign_manifest(world, source, entries, generated_at=DEFAULT_ISSUED)
    rt = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))

    for bad_loc in ("not-a-mapping", 123):
        with pytest.raises(ValueError, match="locator"):
            verify_decomposition_manifest_admission(
                runtime=rt, pins=world["pins"], store=world["store"], source=source, adr_bytes=world["adr_bytes"],
                inventory_locator=bad_loc, manifest_locator=man_loc, allow_synthetic_dispositions=True,
            )
        with pytest.raises(ValueError, match="locator"):
            verify_decomposition_manifest_admission(
                runtime=rt, pins=world["pins"], store=world["store"], source=source, adr_bytes=world["adr_bytes"],
                inventory_locator=world["inventory"][1], manifest_locator=bad_loc, allow_synthetic_dispositions=True,
            )

    man_extra = copy.deepcopy(man_ok)
    man_extra["integrity"]["unexpected"] = "bad"
    _, man_extra_loc = sign_and_put(world["store"], man_extra, world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])
    with pytest.raises(ValueError, match="integrity"):
        verify_decomposition_manifest_admission(
            runtime=rt, pins=world["pins"], store=world["store"], source=source, adr_bytes=world["adr_bytes"],
            inventory_locator=world["inventory"][1], manifest_locator=man_extra_loc, allow_synthetic_dispositions=True,
        )

    inv_extra = copy.deepcopy(world["inventory"][0])
    inv_extra["integrity"]["unexpected"] = "bad"
    _, inv_extra_loc = sign_and_put(world["store"], inv_extra, world["profiles"]["smart_ads/artifact_contract_inventory/v1"]["domain_prefix"], world["anchor_key"][0])
    with pytest.raises(ValueError, match="integrity"):
        verify_decomposition_manifest_admission(
            runtime=rt, pins=world["pins"], store=world["store"], source=source, adr_bytes=world["adr_bytes"],
            inventory_locator=inv_extra_loc, manifest_locator=man_loc, allow_synthetic_dispositions=True,
        )

    hd_extra = copy.deepcopy(world["head"][0])
    hd_extra["integrity"]["unexpected"] = "bad"
    _, hd_extra_loc = sign_and_put(world["store"], hd_extra, world["profiles"][HEAD]["domain_prefix"], world["anchor_key"][0])
    with pytest.raises(ValueError, match="integrity"):
        verify_d4_key_state_chain(
            world["store"], cfg=world["config"], profiles=world["profiles"], pins=world["pins"],
            checkpoint_locator=world["checkpoint"][1], head_locator=hd_extra_loc, clock=ClockInterval(DEFAULT_NOW, DEFAULT_NOW),
        )


def test_build_chain_cap_and_intermediate_ratified_parity(tmp_path, monkeypatch):
    from tools.governance import decomposition_manifest_chain as chain_mod

    world = build_ephemeral_b2_world(tmp_path)
    source, entries = make_sample_source_and_entries()
    _, m1_loc = _build_and_sign_manifest(world, source, entries, generated_at="2026-09-07T10:00:00Z")
    _, m2_loc = _build_and_sign_manifest(world, source, entries, generated_at="2026-09-07T10:00:01Z", supersedes_loc=m1_loc, correction_reason="c2")
    _, m3_loc = _build_and_sign_manifest(world, source, entries, generated_at="2026-09-07T10:00:02Z", supersedes_loc=m2_loc, correction_reason="c3")

    monkeypatch.setattr(chain_mod, "MAX_MANIFEST_CHAIN_STEPS", 4)
    _, m4_loc = _build_and_sign_manifest(world, source, entries, generated_at="2026-09-07T10:00:03Z", supersedes_loc=m3_loc, correction_reason="c4")
    with pytest.raises(ValueError, match="exceeds 256 links"):
        _build_and_sign_manifest(world, source, entries, generated_at="2026-09-07T10:00:04Z", supersedes_loc=m4_loc, correction_reason="c5")
    monkeypatch.undo()

    source44, entries44, _ = _make_ratified_44_path_fixture(tmp_path, monkeypatch)
    rat_ov = {"artifact_kind": "decomposition_inputs_draft", "draft_contract": dec.CONTRACT, "inventory": dec.resolve_inventory(source44), "entries": entries44}
    _, g_loc = _build_and_sign_manifest(world, source44, entries44, generated_at="2026-09-07T10:00:00Z", allow_synthetic=True, ratified_override=rat_ov)
    bad_inv = copy.deepcopy(dec.resolve_inventory(source44))
    bad_inv["items"][0]["coverage_role"] = "tampered_intermediate"
    m_mid = {"$schema": MANIFEST, "generated_at": "2026-09-07T10:00:01Z", "supersedes_manifest_locator": g_loc, "supersedes_digest": g_loc["content_digest"], "correction_reason": "mid", "source_inventory": bad_inv, "coverage_assertion": dec.build_candidate(source44, dec.resolve_inventory(source44), entries44, "2026-09-07T10:00:01Z")["payload"]["coverage_assertion"], "entries": entries44, "integrity": {"key_id": world["owner_key"][2], "key_registry_snapshot_locator": world["registry"][1]}}
    m_mid["manifest_digest"] = dec.manifest_digest(m_mid)
    _, mid_loc = sign_and_put(world["store"], m_mid, world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])
    with pytest.raises(ValueError, match="inventory_digest|ratified"):
        _build_and_sign_manifest(world, source44, entries44, generated_at="2026-09-07T10:00:02Z", supersedes_loc=mid_loc, correction_reason="c3", allow_synthetic=True, ratified_override=rat_ov)
