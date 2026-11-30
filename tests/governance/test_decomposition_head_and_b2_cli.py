"""Tests for Stage-5 decomposition_manifest_head/v1, single CAS, and smart_ads cross-parity."""
from __future__ import annotations

import base64
from collections.abc import Mapping
import copy
import json
from pathlib import Path
from typing import Any

import pytest

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.application.predecessor_validators import verify_stored_decomposition_tip
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.ports.consumer import P1SignatureVerifierPort

from tools.governance import decomposition as dec, decomposition_scope as scope, p1
from tools.governance.decomposition_d4_builders import (
    DECOMPOSITION_HEAD_ACTION,
    DECOMPOSITION_HEAD_ROLE,
    DECOMPOSITION_HEAD_SCHEMA,
)
from tools.governance.decomposition_envelope import build_decomposition_manifest_envelope
from tools.governance.decomposition_head import (
    DECOMPOSITION_HEAD_DOMAIN_PREFIX,
    build_decomposition_head_envelope,
    verify_decomposition_head,
)
from tools.governance.decomposition_local_runtime import (
    LocalFileProtectedRuntime,
    advance_d4_key_state,
    init_local_d4_runtime,
)
from tools.governance.decomposition_runtime import CHECKPOINT, HEAD, MANIFEST, STATE, ClockInterval

from tests.governance._decomposition_b2_fixtures import (
    DEFAULT_ISSUED,
    DEFAULT_NOW,
    REPO_ROOT,
    build_ephemeral_b2_world,
    make_sample_source_and_entries,
    make_sequence_clock_provider,
    sign_and_put,
)

_ADR_9_2_REF = {
    "repository": "aiconnai/smart-ads",
    "commit_sha": "a3f19ef668748c64c5c679710c231426c5e05f6a",
    "path": "docs/adr/ADR-0001-smart-ads-read-gateway.md",
    "file_content_sha256": "sha256:239b53e0af44c176b78c363dc271c9fd882910bd4ab2ffb6844cb8fb2458640e",
    "section": "9.2",
}


def _init_runtime(tmp_path: Path, world: dict[str, Any], *, name: str = "runtime-state") -> Path:
    rt_dir = tmp_path / name
    init_local_d4_runtime(
        runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"],
        config=world["config"], adr_bytes=world["adr_bytes"],
        checkpoint_locator=world["checkpoint"][1], head_locator=world["head"][1],
        clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]),
        clock_mode="explicit_fixture_interval",
    )
    return rt_dir


def _put_manifest(
    world: dict[str, Any], source: scope.SourceSnapshot, entries: list[dict[str, Any]], *,
    generated_at: str, supersedes_loc: dict[str, Any] | None = None,
    correction_reason: str | None = None, reg_loc: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    params = {
        "artifact_kind": "decomposition_inputs_draft",
        "draft_contract": dec.CONTRACT,
        "inventory": dec.resolve_inventory(source),
        "entries": entries,
    }
    env = build_decomposition_manifest_envelope(
        source, params, generated_at=generated_at, signer_key_id=world["owner_key"][2],
        registry_locator=reg_loc or world["registry"][1], store=world["store"],
        supersedes_manifest_locator=supersedes_loc, correction_reason=correction_reason,
        allow_synthetic_dispositions=True,
    )
    return sign_and_put(world["store"], env, world["profiles"][MANIFEST]["domain_prefix"], world["owner_key"][0])


def _put_head(
    world: dict[str, Any], manifest_loc: dict[str, Any], *, updated_at_utc: str,
    update_kind: str, previous_head_loc: dict[str, Any] | None = None, reg_loc: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    env = build_decomposition_head_envelope(
        world["store"], active_manifest_locator=manifest_loc, updated_at_utc=updated_at_utc,
        update_kind=update_kind, signer_key_id=world["head_service_key"][2],
        registry_locator=reg_loc or world["registry"][1], previous_head_locator=previous_head_loc,
    )
    return sign_and_put(world["store"], env, DECOMPOSITION_HEAD_DOMAIN_PREFIX, world["head_service_key"][0])


def _compliant_44_entry(item: dict[str, Any]) -> dict[str, Any]:
    path = item["source_path"]
    group = dec.path_routing_group(path)
    base = {
        "inventory_id": item["inventory_id"], "system_id": path, "system_owner": "principal:ronaldo",
        "target_selector": None, "deferral_authority_ref": None, "rejection_reason": None,
        "compatibility_surface": [], "blocking_defects": [],
    }
    if group in ("pinna-write-plane", "google-canary", "funnel"):
        return {**base, "decision_status": "deferred", "migration_mode": dec.GROUP_MODES[group],
                "target_repository": scope.REPOSITORY, "target_layer": None, "target_path": None,
                "deferral_authority_ref": dict(_ADR_9_2_REF), "preserved_invariants": ["deferred"], "required_tests": []}
    if group in ("ledger-controller", "disablement-governance"):
        return {**base, "decision_status": "approved", "migration_mode": "legacy_governance_only",
                "target_repository": scope.REPOSITORY, "target_layer": "legacy_governance",
                "target_path": path, "preserved_invariants": ["retained"], "required_tests": ["tests/test_stub.py"]}
    return {**base, "decision_status": "approved", "migration_mode": "repository_tooling",
            "target_repository": "aiconnai/smart-ads", "target_layer": "repository_tooling",
            "target_path": f"tooling/governance/{item['inventory_id'].split(':')[1][:12]}.py",
            "preserved_invariants": ["fail_closed"], "required_tests": ["tests/test_stub.py"]}


def _make_44_path_source_and_entries() -> tuple[scope.SourceSnapshot, list[dict[str, Any]]]:
    paths: list[str] = json.loads(
        (REPO_ROOT / "tests/governance/fixtures/decomposition_scope_paths.json").read_text(encoding="utf-8")
    )
    files = {
        p: (b"def test_stub():\n    return 1\n" if p == dec.SECURITY_PATH else f"# {p}\n".encode("utf-8"))
        for p in paths
    }
    source = scope.SourceSnapshot(files, {p: "100644" for p in paths})
    inv = dec.resolve_inventory(source)
    return source, [_compliant_44_entry(item) for item in inv["items"]]


class _OpenSslStoreP1Verifier(P1SignatureVerifierPort):
    """Real OpenSSL Ed25519 verifier implementing `smart_ads` P1SignatureVerifierPort."""

    def __init__(self, anchor_raw32: bytes) -> None:
        self._anchor_raw32 = anchor_raw32
        self.verified_schemas: list[str] = []

    def verify_p1_envelope_signature(
        self, *, envelope: Mapping[str, Any], domain_prefix: str, store: Any
    ) -> None:
        integ = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True)
        reg = store.get_json_artifact(integ.key_registry_snapshot_locator)
        try:
            p1.verify_envelope(dict(reg), p1.DOMAIN_PREFIXES["key_authorization_registry/v1"], self._anchor_raw32)
            matches = [e for e in reg.get("entries", []) if e.get("key_id") == integ.key_id]
            if len(matches) != 1 or matches[0].get("lifecycle_state") != "active":
                raise ClosedValidationError("unauthorized or inactive signer in registry")
            pub_raw32 = p1.decode_public_key_entry(matches[0], label="smart_ads_parity")
            p1.verify_envelope(dict(envelope), domain_prefix, pub_raw32)
        except ClosedValidationError:
            raise
        except Exception as exc:
            raise ClosedValidationError(f"OpenSSL P1 verification failed: {exc}") from exc
        self.verified_schemas.append(str(envelope.get("$schema")))


def test_build_head_genesis_correction_and_reject_rebase(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    source, entries = make_sample_source_and_entries()
    _, man1_loc = _put_manifest(world, source, entries, generated_at=DEFAULT_ISSUED)
    head1_u = build_decomposition_head_envelope(
        world["store"], active_manifest_locator=man1_loc, updated_at_utc=DEFAULT_ISSUED,
        update_kind="genesis", signer_key_id=world["head_service_key"][2], registry_locator=world["registry"][1],
    )
    assert head1_u["$schema"] == DECOMPOSITION_HEAD_SCHEMA and head1_u["head_epoch"] == 1
    assert head1_u["previous_head_locator"] is None and head1_u["previous_head_digest"] is None
    assert head1_u["active_manifest_digest"] == man1_loc["content_digest"]
    assert set(head1_u["integrity"]) == {"key_id", "key_registry_snapshot_locator"}

    _, head1_loc = sign_and_put(world["store"], head1_u, DECOMPOSITION_HEAD_DOMAIN_PREFIX, world["head_service_key"][0])
    entries2 = copy.deepcopy(entries)
    entries2[0]["preserved_invariants"] = ["fail_closed", "v2"]
    _, man2_loc = _put_manifest(
        world, source, entries2, generated_at=DEFAULT_NOW, supersedes_loc=man1_loc, correction_reason="c2"
    )
    head2, head2_loc = _put_head(
        world, man2_loc, updated_at_utc=DEFAULT_NOW, update_kind="correction", previous_head_loc=head1_loc
    )
    assert head2["head_epoch"] == 2 and head2["previous_head_locator"] == head1_loc
    assert head2["previous_head_digest"] == head1_loc["content_digest"]

    with pytest.raises(ValueError, match="rebase"):
        build_decomposition_head_envelope(
            world["store"], active_manifest_locator=man2_loc, updated_at_utc=DEFAULT_NOW,
            update_kind="rebase", signer_key_id=world["head_service_key"][2],
            registry_locator=world["registry"][1], previous_head_locator=head1_loc,
        )
    rebase_tampered = copy.deepcopy(head2)
    rebase_tampered["update_kind"] = "rebase"
    _, rebase_loc = sign_and_put(world["store"], rebase_tampered, DECOMPOSITION_HEAD_DOMAIN_PREFIX, world["head_service_key"][0])
    with pytest.raises(ValueError, match="rebase"):
        verify_decomposition_head(mode="chain", store=world["store"], head_locator=rebase_loc, allow_synthetic_dispositions=True)


def test_verify_head_signature_chain_and_epoch4_rejection(tmp_path: Path) -> None:
    epoch4_params = json.loads((REPO_ROOT / "docs/governance/registry-epoch4/params/params_registry_epoch4.json").read_text(encoding="utf-8"))
    assert all(e["role"] != DECOMPOSITION_HEAD_ROLE for e in epoch4_params["entries"])
    assert all(a["action"] != DECOMPOSITION_HEAD_ACTION for e in epoch4_params["entries"] for a in e["allowed_actions"])

    world = build_ephemeral_b2_world(tmp_path)
    source, entries = make_sample_source_and_entries()
    _, man1_loc = _put_manifest(world, source, entries, generated_at=DEFAULT_ISSUED)
    _, head1_loc = _put_head(world, man1_loc, updated_at_utc=DEFAULT_ISSUED, update_kind="genesis")
    entries2 = copy.deepcopy(entries)
    entries2[0]["preserved_invariants"] = ["fail_closed", "v2"]
    _, man2_loc = _put_manifest(world, source, entries2, generated_at=DEFAULT_NOW, supersedes_loc=man1_loc, correction_reason="c2")
    _, head2_loc = _put_head(world, man2_loc, updated_at_utc=DEFAULT_NOW, update_kind="correction", previous_head_loc=head1_loc)

    svc_pub_b64 = base64.b64encode(world["head_service_key"][1]).decode("ascii")
    sig_res = verify_decomposition_head(
        mode="signature", store=world["store"], head_locator=head2_loc,
        expected_active_head_locator=head2_loc, pubkey_raw_base64=svc_pub_b64,
    )
    assert sig_res["verification_status"] == "VERIFIED"
    assert sig_res["authority_mode"] == "standalone_signature_non_authoritative"

    owner_pub_b64 = base64.b64encode(world["owner_key"][1]).decode("ascii")
    with pytest.raises(ValueError, match="key_id|signature"):
        verify_decomposition_head(mode="signature", store=world["store"], head_locator=head2_loc, pubkey_raw_base64=owner_pub_b64)
    chain_res = verify_decomposition_head(
        mode="chain", store=world["store"], head_locator=head2_loc, source=source, allow_synthetic_dispositions=True
    )
    assert chain_res["verification_status"] == "VERIFIED" and chain_res["head_chain_length"] == 2

    w_ep4 = build_ephemeral_b2_world(tmp_path / "ep4", head_service_in_registry=False, start_registry_epoch=4)
    rt_ep4_dir = _init_runtime(tmp_path / "ep4", w_ep4)
    _, m4_loc = _put_manifest(w_ep4, source, entries, generated_at=DEFAULT_ISSUED)
    _, h4_loc = _put_head(w_ep4, m4_loc, updated_at_utc=DEFAULT_ISSUED, update_kind="genesis")
    with pytest.raises(ValueError, match="signer|registry|role|action"):
        verify_decomposition_head(mode="chain", store=w_ep4["store"], head_locator=h4_loc, allow_synthetic_dispositions=True)
    rt_ep4 = LocalFileProtectedRuntime(rt_ep4_dir, w_ep4["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    with pytest.raises(ValueError, match="signer|registry|role|action"):
        verify_decomposition_head(
            mode="d4-tip", store=w_ep4["store"], head_locator=h4_loc, source=source, runtime=rt_ep4,
            pins=w_ep4["pins"], adr_bytes=w_ep4["adr_bytes"], inventory_locator=w_ep4["inventory"][1],
            advance_cas=True, allow_synthetic_dispositions=True,
        )


def test_tampered_head_fields_digests_timestamps_epochs_and_pairing_rejected(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    source, entries = make_sample_source_and_entries()
    _, man1_loc = _put_manifest(world, source, entries, generated_at=DEFAULT_ISSUED)
    head1, head1_loc = _put_head(world, man1_loc, updated_at_utc=DEFAULT_ISSUED, update_kind="genesis")
    entries2 = copy.deepcopy(entries)
    entries2[0]["preserved_invariants"] = ["fail_closed", "v2"]
    _, man2_loc = _put_manifest(world, source, entries2, generated_at=DEFAULT_NOW, supersedes_loc=man1_loc, correction_reason="c2")
    head2, head2_loc = _put_head(world, man2_loc, updated_at_utc=DEFAULT_NOW, update_kind="correction", previous_head_loc=head1_loc)

    with pytest.raises(ValueError, match="supersede"):
        build_decomposition_head_envelope(
            world["store"], active_manifest_locator=man1_loc, updated_at_utc=DEFAULT_NOW,
            update_kind="correction", signer_key_id=world["head_service_key"][2],
            registry_locator=world["registry"][1], previous_head_locator=head1_loc,
        )
    mutations = [
        {"scope_digest": "sha256:" + "a" * 64},
        {"head_epoch": 3},
        {"updated_at_utc": "2026-09-07T09:59:59Z"},
        {"active_manifest_digest": "sha256:" + "b" * 64},
        {"previous_head_digest": "sha256:" + "c" * 64},
        {"commit_sha": "0" * 40},
    ]
    for patch in mutations:
        bad = copy.deepcopy(head2)
        bad.update(patch)
        _, bad_loc = sign_and_put(world["store"], bad, DECOMPOSITION_HEAD_DOMAIN_PREFIX, world["head_service_key"][0])
        with pytest.raises(ValueError):
            verify_decomposition_head(mode="chain", store=world["store"], head_locator=bad_loc, source=source, allow_synthetic_dispositions=True)
    with pytest.raises(ValueError, match="expected_active_head_locator"):
        verify_decomposition_head(
            mode="chain", store=world["store"], head_locator=head2_loc,
            expected_active_head_locator=head1_loc, allow_synthetic_dispositions=True,
        )


def test_d4_tip_single_atomic_cas_and_stale_or_expired_conflicts(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    rt_dir = _init_runtime(tmp_path, world)
    source, entries = make_sample_source_and_entries()
    _, man1_loc = _put_manifest(world, source, entries, generated_at=DEFAULT_ISSUED)
    _, head1_loc = _put_head(world, man1_loc, updated_at_utc=DEFAULT_ISSUED, update_kind="genesis")

    rt = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    dry = verify_decomposition_head(
        mode="d4-tip", store=world["store"], head_locator=head1_loc, source=source, runtime=rt,
        pins=world["pins"], adr_bytes=world["adr_bytes"], inventory_locator=world["inventory"][1],
        advance_cas=False, allow_synthetic_dispositions=True,
    )
    assert dry["cas_swapped"] is False and rt.read_decomposition_head(world["pins"].decomposition_head_register) == (None, 0)

    pub1 = verify_decomposition_head(
        mode="d4-tip", store=world["store"], head_locator=head1_loc, source=source, runtime=rt,
        pins=world["pins"], adr_bytes=world["adr_bytes"], inventory_locator=world["inventory"][1],
        advance_cas=True, allow_synthetic_dispositions=True,
    )
    assert pub1["cas_swapped"] is True and pub1["decomposition_floor_epoch"] == 1
    assert rt.read_decomposition_head(world["pins"].decomposition_head_register) == (head1_loc, 1)
    floor_v2 = rt.read_checkpoint(world["pins"].checkpoint_register)[1]
    assert floor_v2.version == "v:2"

    with pytest.raises(ValueError, match="CAS conflict"):
        verify_decomposition_head(
            mode="d4-tip", store=world["store"], head_locator=head1_loc, source=source, runtime=rt,
            pins=world["pins"], adr_bytes=world["adr_bytes"], inventory_locator=world["inventory"][1],
            advance_cas=True, allow_synthetic_dispositions=True,
        )
    assert rt.read_checkpoint(world["pins"].checkpoint_register)[1] == floor_v2

    entries2 = copy.deepcopy(entries)
    entries2[0]["preserved_invariants"] = ["fail_closed", "v2"]
    _, man2_loc = _put_manifest(world, source, entries2, generated_at=DEFAULT_NOW, supersedes_loc=man1_loc, correction_reason="c2")
    _, head2_loc = _put_head(world, man2_loc, updated_at_utc=DEFAULT_NOW, update_kind="correction", previous_head_loc=head1_loc)
    rt_exp = LocalFileProtectedRuntime(
        rt_dir, world["pins"],
        clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW), ClockInterval("2026-09-07T10:06:00Z", "2026-09-07T10:06:00Z")]),
    )
    with pytest.raises(ValueError, match="stale"):
        verify_decomposition_head(
            mode="d4-tip", store=world["store"], head_locator=head2_loc, source=source, runtime=rt_exp,
            pins=world["pins"], adr_bytes=world["adr_bytes"], inventory_locator=world["inventory"][1],
            advance_cas=True, allow_synthetic_dispositions=True,
        )
    assert rt.read_decomposition_head(world["pins"].decomposition_head_register) == (head1_loc, 1)
    assert rt.read_checkpoint(world["pins"].checkpoint_register)[1] == floor_v2


def test_d4_tip_post_cas_observation_rollback_future_and_revocation(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    rt_dir = _init_runtime(tmp_path, world)
    source, entries = make_sample_source_and_entries()
    _, man1_loc = _put_manifest(world, source, entries, generated_at=DEFAULT_ISSUED)
    _, head1_loc = _put_head(world, man1_loc, updated_at_utc=DEFAULT_ISSUED, update_kind="genesis")
    _, head_future_loc = _put_head(world, man1_loc, updated_at_utc="2026-09-07T10:00:05Z", update_kind="genesis")

    rt = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    with pytest.raises(ValueError, match="future"):
        verify_decomposition_head(
            mode="d4-tip", store=world["store"], head_locator=head_future_loc, source=source, runtime=rt,
            pins=world["pins"], adr_bytes=world["adr_bytes"], inventory_locator=world["inventory"][1],
            advance_cas=False, allow_synthetic_dispositions=True,
        )

    class _MovedPostCasRuntime(LocalFileProtectedRuntime):
        def observe_head_and_clock(self, register: str):
            _, clk = super().observe_head_and_clock(register)
            moved = dict(self.read_head(register))
            moved["content_digest"] = "sha256:" + "f" * 64
            return moved, clk

    rt_moved = _MovedPostCasRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    pub_moved = verify_decomposition_head(
        mode="d4-tip", store=world["store"], head_locator=head1_loc, source=source, runtime=rt_moved,
        pins=world["pins"], adr_bytes=world["adr_bytes"], inventory_locator=world["inventory"][1], advance_cas=True, allow_synthetic_dispositions=True,
    )
    assert pub_moved["verification_status"] == "VERIFIED" and pub_moved["cas_swapped"] is True and pub_moved["head_locator"] == head1_loc
    assert pub_moved["post_cas_observation"]["status"] == "OBSERVATION_DIVERGED" and rt.read_decomposition_head(world["pins"].decomposition_head_register) == (head1_loc, 1)

    reg6 = copy.deepcopy(world["registry"][0])
    reg6["epoch"] = 6
    reg6["entries"][2]["lifecycle_state"] = "revoked"
    _, reg6_loc = sign_and_put(world["store"], reg6, p1.DOMAIN_PREFIXES["key_authorization_registry/v1"], world["anchor_key"][0])
    from tools.governance.decomposition_d4_builders import build_current_key_state, build_current_key_state_head, build_key_state_checkpoint
    common = {"trust_anchor_id": world["config"]["trust_anchor_id"], "cell_id": world["config"]["cell_id"], "issued_at_utc": DEFAULT_NOW, "valid_until_utc": "2026-09-07T10:10:00Z", "maximum_age_seconds": 600, "signer_key_id": world["anchor_key"][2]}
    _, st2_loc = sign_and_put(world["store"], build_current_key_state({**common, "epoch": 2, "registry_locator": reg6_loc, "predecessor_state_locator": world["state"][1]}, store=world["store"]), world["profiles"][STATE]["domain_prefix"], world["anchor_key"][0])
    _, hd2_loc = sign_and_put(world["store"], build_current_key_state_head({**common, "epoch": 2, "current_state_locator": st2_loc, "predecessor_head_locator": world["head"][1]}, store=world["store"]), world["profiles"][HEAD]["domain_prefix"], world["anchor_key"][0])
    _, ckpt2_loc = sign_and_put(world["store"], build_key_state_checkpoint({**common, "highest_seen_epoch": 2, "head_digest": hd2_loc["content_digest"]}), world["profiles"][CHECKPOINT]["domain_prefix"], world["anchor_key"][0])
    advance_d4_key_state(runtime_state_dir=rt_dir, store=world["store"], pins=world["pins"], adr_bytes=world["adr_bytes"], checkpoint_locator=ckpt2_loc, head_locator=hd2_loc, clock_provider=make_sequence_clock_provider([ClockInterval(DEFAULT_NOW, DEFAULT_NOW)]))
    with pytest.raises(ValueError, match="revoked|expired"):
        verify_decomposition_head(
            mode="d4-tip", store=world["store"], head_locator=head1_loc, source=source, runtime=rt,
            pins=world["pins"], adr_bytes=world["adr_bytes"], inventory_locator=world["inventory"][1], advance_cas=False, allow_synthetic_dispositions=True,
        )


def _seed_44_path_genesis_and_two_corrections(
    world: dict[str, Any],
) -> tuple[scope.SourceSnapshot, list[tuple[dict[str, Any], dict[str, Any]]]]:
    source44, entries1 = _make_44_path_source_and_entries()
    entries2, entries3 = copy.deepcopy(entries1), copy.deepcopy(entries1)
    idx_mod = next(i for i, e in enumerate(entries1) if e["decision_status"] == "approved")
    entries2[idx_mod]["preserved_invariants"] = [*entries1[idx_mod]["preserved_invariants"], "correction_1"]
    entries3[idx_mod]["preserved_invariants"] = [*entries2[idx_mod]["preserved_invariants"], "correction_2"]
    _, m1_loc = _put_manifest(world, source44, entries1, generated_at="2026-09-07T10:00:00Z")
    _, h1_loc = _put_head(world, m1_loc, updated_at_utc="2026-09-07T10:00:00Z", update_kind="genesis")
    _, m2_loc = _put_manifest(world, source44, entries2, generated_at="2026-09-07T10:00:01Z", supersedes_loc=m1_loc, correction_reason="corr_1")
    _, h2_loc = _put_head(world, m2_loc, updated_at_utc="2026-09-07T10:00:01Z", update_kind="correction", previous_head_loc=h1_loc)
    _, m3_loc = _put_manifest(world, source44, entries3, generated_at="2026-09-07T10:00:02Z", supersedes_loc=m2_loc, correction_reason="corr_2")
    _, h3_loc = _put_head(world, m3_loc, updated_at_utc="2026-09-07T10:00:02Z", update_kind="correction", previous_head_loc=h2_loc)
    return source44, [(h1_loc, m1_loc), (h2_loc, m2_loc), (h3_loc, m3_loc)]


def test_cross_parity_with_smart_ads_verify_stored_decomposition_tip_genesis_and_two_corrections(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path)
    rt_dir = _init_runtime(tmp_path, world)
    rt = LocalFileProtectedRuntime(rt_dir, world["pins"], clock_provider=make_sequence_clock_provider([ClockInterval("2026-09-07T10:00:03Z", "2026-09-07T10:00:03Z")]))
    source44, chain_pairs = _seed_44_path_genesis_and_two_corrections(world)
    fs_store = FilesystemCellObjectStore(world["store_root"])
    for idx, (h_loc, m_loc) in enumerate(chain_pairs, start=1):
        res = verify_decomposition_head(
            mode="d4-tip", store=world["store"], head_locator=h_loc, expected_active_head_locator=h_loc,
            source=source44, runtime=rt, pins=world["pins"], adr_bytes=world["adr_bytes"],
            inventory_locator=world["inventory"][1], advance_cas=True, allow_synthetic_dispositions=True,
        )
        assert res["verification_status"] == "VERIFIED" and res["decomposition_floor_epoch"] == idx
        verifier = _OpenSslStoreP1Verifier(world["anchor_key"][1])
        smart_h = ArtifactLocator.from_dict(h_loc, expected_type=DECOMPOSITION_HEAD_SCHEMA)
        smart_m = ArtifactLocator.from_dict(m_loc, expected_type=MANIFEST)
        head_dict, man_dict = verify_stored_decomposition_tip(
            fs_store, head_locator=smart_h, expected_active_head_locator=smart_h,
            manifest_locator=smart_m, expected_manifest_digest=smart_m.content_digest,
            signature_verifier=verifier, require_signed=True,
        )
        assert head_dict["head_epoch"] == idx and man_dict["manifest_digest"] == res["active_manifest_semantic_digest"]
        assert DECOMPOSITION_HEAD_SCHEMA in verifier.verified_schemas and MANIFEST in verifier.verified_schemas

    h1_loc, _ = chain_pairs[0]
    h3_loc, m3_loc = chain_pairs[2]
    smart_h3 = ArtifactLocator.from_dict(h3_loc, expected_type=DECOMPOSITION_HEAD_SCHEMA)
    smart_h1 = ArtifactLocator.from_dict(h1_loc, expected_type=DECOMPOSITION_HEAD_SCHEMA)
    smart_m3 = ArtifactLocator.from_dict(m3_loc, expected_type=MANIFEST)
    with pytest.raises(ValueError):
        verify_decomposition_head(
            mode="d4-tip", store=world["store"], head_locator=h3_loc, expected_active_head_locator=h1_loc,
            source=source44, runtime=rt, pins=world["pins"], adr_bytes=world["adr_bytes"],
            inventory_locator=world["inventory"][1], advance_cas=False, allow_synthetic_dispositions=True,
        )
    with pytest.raises(ClosedValidationError):
        verify_stored_decomposition_tip(
            fs_store, head_locator=smart_h3, expected_active_head_locator=smart_h1,
            manifest_locator=smart_m3, expected_manifest_digest=smart_m3.content_digest,
            signature_verifier=_OpenSslStoreP1Verifier(world["anchor_key"][1]), require_signed=True,
        )
