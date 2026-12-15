"""Non-PG unit tests for ``verified_d4_admin`` using ``FakeServer`` + real ``Ed25519D4Verifier``."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from smart_ads.adapters.storage import InMemoryCellObjectStore
from tests.d4_runtime._fake_pg import FakeServer
from tests.governance._decomposition_b2_fixtures import (
    DEFAULT_ISSUED,
    DEFAULT_NOW,
    DEFAULT_UNTIL,
    build_current_key_state_head,
    build_ephemeral_b2_world,
    sign_and_put,
)
from tools.governance.decomposition_d4_builders import build_current_key_state, build_key_state_checkpoint
from tools.governance.decomposition_runtime import CHECKPOINT, HEAD, STATE
from tools.governance.jcs import canonicalize
from tools.governance.locator import make_locator
from tools.readiness_ops import (
    Ed25519D4Verifier,
    VerifiedAdminError,
    verified_install_installation,
    verified_publish_key_state,
)


def _populate_store(world: dict[str, Any]) -> InMemoryCellObjectStore:
    obj_store = InMemoryCellObjectStore()
    for key in ("registry", "state", "head", "checkpoint"):
        obj_store.put_bytes(canonicalize(world[key][0]))
    return obj_store


def test_verified_d4_admin_ed25519_prechecks_and_fake_pg_lifecycle(tmp_path: Path) -> None:
    world = build_ephemeral_b2_world(tmp_path, checkpoint_epoch=0)
    pins = world["pins"]
    config_bytes = canonicalize(world["config"])
    store = world["store"]
    anchor_priv, _, anchor_kid = world["anchor_key"]
    profiles = world["profiles"]
    head_obj, head_loc = world["head"]
    ckpt_obj, ckpt_loc = world["checkpoint"]
    state_loc = world["state"][1]

    obj_store = _populate_store(world)
    server = FakeServer()
    conn = server.connect()
    try:
        # 1. Tampered config rejected before touching DB
        with pytest.raises(VerifiedAdminError, match="configuration_digest"):
            verified_install_installation(
                conn, pins=pins, config_bytes=b"{}", store=obj_store,
                head_locator=head_loc, checkpoint_locator=ckpt_loc,
            )
        assert server.commits == 0

        # 2. Tampered Ed25519 head signature rejected by default Ed25519D4Verifier before DB
        bad_head = {**head_obj, "integrity": {**head_obj["integrity"], "signature_base64": "AAAA"}}
        bad_head_loc = make_locator(bad_head["$schema"], canonicalize(bad_head))
        obj_store.put_bytes(canonicalize(bad_head))
        with pytest.raises(VerifiedAdminError):
            verified_install_installation(
                conn, pins=pins, config_bytes=config_bytes, store=obj_store,
                head_locator=bad_head_loc, checkpoint_locator=ckpt_loc,
            )
        assert server.commits == 0

        # 3. Real Ed25519 verified install succeeds
        assert isinstance(Ed25519D4Verifier(), object)
        assert verified_install_installation(
            conn, pins=pins, config_bytes=config_bytes, store=obj_store,
            head_locator=head_loc, checkpoint_locator=ckpt_loc, last_clock_lower_utc=DEFAULT_NOW,
        ) == (1, 0)
        assert server.commits == 1

        # 4. Epoch 2 chain built & signed via Ed25519
        common = {
            "trust_anchor_id": world["config"]["trust_anchor_id"],
            "cell_id": pins.cell_id,
            "issued_at_utc": DEFAULT_ISSUED,
            "valid_until_utc": DEFAULT_UNTIL,
            "maximum_age_seconds": 600,
            "signer_key_id": anchor_kid,
        }
        state2_u = build_current_key_state(
            {**common, "epoch": 2, "registry_locator": world["registry"][1], "predecessor_state_locator": state_loc},
            store=store,
        )
        state2, state2_loc = sign_and_put(store, state2_u, profiles[STATE]["domain_prefix"], anchor_priv)
        head2_u = build_current_key_state_head(
            {**common, "epoch": 2, "current_state_locator": state2_loc, "predecessor_head_locator": head_loc},
            store=store,
        )
        head2, head2_loc = sign_and_put(store, head2_u, profiles[HEAD]["domain_prefix"], anchor_priv)
        ckpt2_u = build_key_state_checkpoint(
            {**common, "highest_seen_epoch": 2, "head_digest": head2_loc["content_digest"]}
        )
        ckpt2, ckpt2_loc = sign_and_put(store, ckpt2_u, profiles[CHECKPOINT]["domain_prefix"], anchor_priv)
        obj_store.put_bytes(canonicalize(state2))
        obj_store.put_bytes(canonicalize(head2))
        obj_store.put_bytes(canonicalize(ckpt2))

        assert verified_publish_key_state(
            conn, pins=pins, config_bytes=config_bytes, store=obj_store,
            expected_head_locator=head_loc, new_head_locator=head2_loc, new_checkpoint_locator=ckpt2_loc,
        ) is True
        assert server.commits == 2
    finally:
        conn.close()
