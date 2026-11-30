"""Shared hermetic fixtures for Subprojeto 11 (Frente B2) governance tests."""
from __future__ import annotations

import base64
from collections.abc import Callable, Sequence
import copy
from pathlib import Path
import subprocess
from typing import Any

from tools.governance import decomposition as dec, p1
from tools.governance.decomposition_admission import profile_proposals
from tools.governance.decomposition_d4_builders import (
    D4_ANCHOR_ACTIONS,
    DECOMPOSITION_HEAD_ACTION,
    DECOMPOSITION_HEAD_ROLE,
    DECOMPOSITION_HEAD_SCHEMA,
    build_artifact_contract_inventory,
    build_current_key_state,
    build_current_key_state_head,
    build_d4_trust_anchor_config,
    build_key_state_checkpoint,
)
from tools.governance.decomposition_local_runtime import B2InstallationPins
from tools.governance.decomposition_runtime import (
    CHECKPOINT,
    HEAD,
    INVENTORY,
    MANIFEST,
    REGISTRY,
    STATE,
    ClockInterval,
)
from tools.governance.decomposition_scope import SourceSnapshot
from tools.governance.jcs import canonicalize
from tools.governance.locator import Store, digest

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ISSUED = "2026-09-07T10:00:00Z"
DEFAULT_NOW = "2026-09-07T10:00:01Z"
DEFAULT_UNTIL = "2027-09-03T00:00:00Z"
DEFAULT_PROOF_UNTIL = "2026-09-07T10:05:00Z"
DEFAULT_VALIDITY = {"from": "2026-09-03T00:00:00Z", "until": DEFAULT_UNTIL}


def load_adr_bytes() -> bytes:
    """Read the approved ADR bytes from the repository."""
    return (REPO_ROOT / "docs/adr/ADR-0001-smart-ads-read-gateway.md").read_bytes()


def make_ed25519_keypair(tmp_dir: Path, name: str) -> tuple[Path, bytes, str]:
    """Create an ephemeral Ed25519 keypair in `tmp_dir`."""
    tmp_dir.mkdir(parents=True, exist_ok=True)
    priv_pem = tmp_dir / f"{name}.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(priv_pem)],
        check=True,
        capture_output=True,
    )
    raw32 = p1.raw_public_key_from_pem(priv_pem)
    return priv_pem, raw32, p1.key_id_for(raw32)


def make_registry_entry(
    raw32: bytes,
    *,
    principal: str,
    tenant: str,
    role: str,
    actions: Sequence[tuple[str, str]],
    validity: dict[str, str] | None = None,
    lifecycle_state: str = "active",
) -> dict[str, Any]:
    """Build one closed `key_authorization_registry/v1` entry."""
    return {
        "key_id": p1.key_id_for(raw32),
        "public_key_base64": base64.b64encode(raw32).decode("ascii"),
        "public_key_sha256": digest(raw32),
        "principal": principal,
        "tenant": tenant,
        "role": role,
        "validity": dict(validity or DEFAULT_VALIDITY),
        "lifecycle_state": lifecycle_state,
        "allowed_actions": [{"schema": s, "action": a} for s, a in actions],
    }


def sign_and_put(
    store: Store,
    envelope: dict[str, Any],
    domain_prefix: str,
    priv_pem: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """P1-sign `envelope` and store canonical bytes in `store`."""
    signed = p1.sign_envelope(copy.deepcopy(envelope), domain_prefix, priv_pem)
    loc = store.put(signed)
    return signed, loc


def make_sequence_clock_provider(
    intervals: Sequence[ClockInterval],
) -> Callable[[], ClockInterval]:
    """Return a clock callback yielding successive intervals (repeating last)."""
    items = list(intervals)
    idx = 0

    def _next() -> ClockInterval:
        nonlocal idx
        pos = min(idx, len(items) - 1)
        idx += 1
        return items[pos]

    return _next


def _seed_ephemeral_registries(
    store: Store,
    *,
    anchor_key: tuple[Path, bytes, str],
    owner_raw: bytes,
    svc_raw: bytes,
    head_service_in_registry: bool,
    start_registry_epoch: int,
    issued_at_utc: str,
) -> dict[int, tuple[dict[str, Any], dict[str, Any]]]:
    anchor_priv, anchor_raw, anchor_kid = anchor_key
    anchor_actions = [*D4_ANCHOR_ACTIONS, (REGISTRY, "registry_issue"), ("smart_ads/test_unused/v1", "unused_action")]
    entries = [
        make_registry_entry(anchor_raw, principal="principal:b2-anchor", tenant="mbras", role="trust_anchor", actions=anchor_actions),
        make_registry_entry(owner_raw, principal="principal:ronaldo", tenant="mbras", role="decomposition_owner", actions=[(MANIFEST, "decomposition_manifest_issue")]),
    ]
    registries: dict[int, tuple[dict[str, Any], dict[str, Any]]] = {}
    prefix = p1.DOMAIN_PREFIXES["key_authorization_registry/v1"]
    for ep in range(1, start_registry_epoch + 1):
        ep_entries = copy.deepcopy(entries)
        if head_service_in_registry and ep >= 5:
            ep_entries.append(
                make_registry_entry(svc_raw, principal="principal:b2-head-service", tenant="mbras", role=DECOMPOSITION_HEAD_ROLE, actions=[(DECOMPOSITION_HEAD_SCHEMA, DECOMPOSITION_HEAD_ACTION)])
            )
        reg_u = {
            "$schema": REGISTRY, "trust_anchor_id": "b2-ephemeral-anchor", "epoch": ep,
            "issued_at_utc": issued_at_utc, "entries": ep_entries,
            "integrity": {"key_id": anchor_kid, "key_registry_snapshot_locator": None},
        }
        registries[ep] = sign_and_put(store, reg_u, prefix, anchor_priv)
    return registries


def _seed_d4_bootstrap_objects(
    store: Store,
    *,
    adr_bytes: bytes,
    profiles: dict[str, dict[str, Any]],
    anchor_priv: Path,
    anchor_kid: str,
    tip_reg_loc: dict[str, Any],
    common: dict[str, Any],
    checkpoint_epoch: int,
) -> dict[str, tuple[dict[str, Any], dict[str, Any]]]:
    inv_u = build_artifact_contract_inventory(
        {**common, "epoch": 1, "predecessor_inventory_locator": None, "registry_locator": tip_reg_loc},
        store=store, adr_bytes=adr_bytes,
    )
    inv, inv_loc = sign_and_put(store, inv_u, profiles[INVENTORY]["domain_prefix"], anchor_priv)
    state_u = build_current_key_state(
        {**common, "epoch": 1, "registry_locator": tip_reg_loc, "predecessor_state_locator": None},
        store=store,
    )
    state, state_loc = sign_and_put(store, state_u, profiles[STATE]["domain_prefix"], anchor_priv)
    head_u = build_current_key_state_head(
        {**common, "epoch": 1, "current_state_locator": state_loc, "predecessor_head_locator": None},
        store=store,
    )
    head, head_loc = sign_and_put(store, head_u, profiles[HEAD]["domain_prefix"], anchor_priv)
    ckpt_digest = None if checkpoint_epoch == 0 else head_loc["content_digest"]
    ckpt_u = build_key_state_checkpoint({**common, "highest_seen_epoch": checkpoint_epoch, "head_digest": ckpt_digest})
    ckpt, ckpt_loc = sign_and_put(store, ckpt_u, profiles[CHECKPOINT]["domain_prefix"], anchor_priv)
    return {"inventory": (inv, inv_loc), "state": (state, state_loc), "head": (head, head_loc), "checkpoint": (ckpt, ckpt_loc)}


def _make_world_config_and_pins(
    anchor_raw: bytes,
    adr_bytes: bytes,
    pre_locs: tuple[dict[str, Any], ...],
    *,
    allow_synthetic_dispositions: bool = True,
) -> tuple[dict[str, Any], B2InstallationPins]:
    config = build_d4_trust_anchor_config(
        {
            "trust_anchor_id": "b2-ephemeral-anchor",
            "public_key_base64": base64.b64encode(anchor_raw).decode("ascii"),
            "public_key_sha256": digest(anchor_raw),
            "validity": dict(DEFAULT_VALIDITY),
            "cell_id": "b2-ephemeral-cell",
            "head_register": "head:b2-ephemeral",
            "checkpoint_register": "checkpoint:b2-ephemeral",
            "installation_authority": "b2-local-fixture-authority",
        },
        adr_bytes,
    )
    pins = B2InstallationPins(
        configuration_digest=digest(canonicalize(config)),
        installation_authority="b2-local-fixture-authority",
        cell_id="b2-ephemeral-cell",
        head_register="head:b2-ephemeral",
        checkpoint_register="checkpoint:b2-ephemeral",
        decomposition_head_register="decomp-head:b2-ephemeral",
        owner_principal="principal:ronaldo",
        owner_tenant="mbras",
        head_service_principal="principal:b2-head-service",
        head_service_tenant="mbras",
        pinned_pre_head_registry_locators=pre_locs,
        allow_synthetic_dispositions=allow_synthetic_dispositions,
    )
    return config, pins


def build_ephemeral_b2_world(
    tmp_path: Path,
    *,
    head_service_in_registry: bool = True,
    start_registry_epoch: int = 5,
    checkpoint_epoch: int = 1,
    issued_at_utc: str = DEFAULT_ISSUED,
    proof_valid_until_utc: str = DEFAULT_PROOF_UNTIL,
    maximum_age_seconds: int = 300,
    allow_synthetic_dispositions: bool = True,
) -> dict[str, Any]:
    """Create a self-contained ephemeral Ed25519 store, D4 chain, and pins."""
    keys_dir = tmp_path / "keys"
    anchor_key = make_ed25519_keypair(keys_dir, "anchor")
    owner_key = make_ed25519_keypair(keys_dir, "owner")
    svc_key = make_ed25519_keypair(keys_dir, "head_service")
    adr_bytes = load_adr_bytes()
    profiles = {p["schema"]: p for p in profile_proposals(adr_bytes)}
    store = Store(tmp_path / "cell-objects")
    registries = _seed_ephemeral_registries(
        store, anchor_key=anchor_key, owner_raw=owner_key[1], svc_raw=svc_key[1],
        head_service_in_registry=head_service_in_registry,
        start_registry_epoch=start_registry_epoch, issued_at_utc=issued_at_utc,
    )
    common = {
        "trust_anchor_id": "b2-ephemeral-anchor", "cell_id": "b2-ephemeral-cell",
        "issued_at_utc": issued_at_utc, "valid_until_utc": proof_valid_until_utc,
        "maximum_age_seconds": maximum_age_seconds, "signer_key_id": anchor_key[2],
    }
    objs = _seed_d4_bootstrap_objects(
        store, adr_bytes=adr_bytes, profiles=profiles, anchor_priv=anchor_key[0],
        anchor_kid=anchor_key[2], tip_reg_loc=registries[start_registry_epoch][1],
        common=common, checkpoint_epoch=checkpoint_epoch,
    )
    pre_locs = tuple(registries[ep][1] for ep in range(1, start_registry_epoch))
    config, pins = _make_world_config_and_pins(
        anchor_key[1], adr_bytes, pre_locs, allow_synthetic_dispositions=allow_synthetic_dispositions
    )
    return {
        "adr_bytes": adr_bytes, "profiles": profiles, "store": store, "store_root": tmp_path / "cell-objects",
        "config": config, "pins": pins, "anchor_key": anchor_key, "owner_key": owner_key,
        "head_service_key": svc_key, "registries": registries,
        "registry": registries[start_registry_epoch], **objs,
    }


def make_sample_source_and_entries() -> tuple[SourceSnapshot, list[dict[str, Any]]]:
    """Build a minimal 1-file SourceSnapshot and valid approved entry."""
    source = SourceSnapshot(
        {"scripts/example.py": b"def example():\n    return 1\n"},
        {"scripts/example.py": "100644"},
    )
    inv = dec.resolve_inventory(source)
    entries = dec.decision_template(inv)
    entries[0].update(
        system_owner="principal:ronaldo",
        decision_status="approved",
        migration_mode="repository_tooling",
        target_repository="aiconnai/smart-ads",
        target_layer="repository_tooling",
        target_path="tooling/governance/example.py",
        preserved_invariants=["fail_closed"],
        required_tests=["tests/test_example.py"],
    )
    return source, entries
