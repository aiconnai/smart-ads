"""Non-PG unit tests for ``verified_d4_admin`` using ``FakeServer`` + real ``Ed25519D4Verifier``."""
from __future__ import annotations

import base64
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
    CallableD4Verifier,
    D4EnvelopeVerifierPort,
    Ed25519D4Verifier,
    VerifiedAdminError,
    verified_install_installation,
    verified_publish_key_state,
)


def _flip_sig_bit(b64_sig: str) -> str:
    raw = bytearray(base64.b64decode(b64_sig))
    raw[0] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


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
    reg_obj, reg_loc = world["registry"]
    state_obj, state_loc = world["state"]
    head_obj, head_loc = world["head"]
    ckpt_obj, ckpt_loc = world["checkpoint"]

    assert isinstance(Ed25519D4Verifier(), D4EnvelopeVerifierPort)
    assert isinstance(CallableD4Verifier(lambda *_a: None), D4EnvelopeVerifierPort)

    obj_store = _populate_store(world)
    server = FakeServer()
    conn = server.connect()
    try:
        # 1. Tampered config & invalid calendar timestamp rejected before DB
        with pytest.raises(VerifiedAdminError, match="configuration_digest"):
            verified_install_installation(
                conn, pins=pins, config_bytes=b"{}", store=obj_store,
                head_locator=head_loc, checkpoint_locator=ckpt_loc,
            )
        with pytest.raises(VerifiedAdminError, match="last_clock_lower_utc"):
            verified_install_installation(
                conn, pins=pins, config_bytes=config_bytes, store=obj_store,
                head_locator=head_loc, checkpoint_locator=ckpt_loc, last_clock_lower_utc="2026-02-31T25:00:00Z",
            )
        assert server.commits == 0

        # 2. Real 64-byte flipped-bit Ed25519 signature fails inside cryptographic verification
        bad_head = {**head_obj, "integrity": {**head_obj["integrity"], "signature_base64": _flip_sig_bit(head_obj["integrity"]["signature_base64"])}}
        bad_head_loc = make_locator(bad_head["$schema"], canonicalize(bad_head))
        obj_store.put_bytes(canonicalize(bad_head))
        with pytest.raises(VerifiedAdminError, match="Ed25519 signature verification failed"):
            verified_install_installation(
                conn, pins=pins, config_bytes=config_bytes, store=obj_store,
                head_locator=bad_head_loc, checkpoint_locator=ckpt_loc,
            )

        # 3. Forged/tampered REGISTRY fails authentication before DB
        bad_reg = {**reg_obj, "integrity": {**reg_obj["integrity"], "signature_base64": _flip_sig_bit(reg_obj["integrity"]["signature_base64"])}}
        bad_reg_loc = make_locator(bad_reg["$schema"], canonicalize(bad_reg))
        obj_store.put_bytes(canonicalize(bad_reg))
        bad_state = {**state_obj, "registry_locator": bad_reg_loc, "integrity": {**state_obj["integrity"], "key_registry_snapshot_locator": bad_reg_loc}}
        bad_state_signed, bad_state_loc = sign_and_put(store, bad_state, profiles[STATE]["domain_prefix"], anchor_priv)
        obj_store.put_bytes(canonicalize(bad_state_signed))
        bad_h2 = {**head_obj, "current_state_locator": bad_state_loc, "current_state_digest": bad_state_loc["content_digest"], "integrity": {**head_obj["integrity"], "key_registry_snapshot_locator": bad_reg_loc}}
        bad_h2_signed, bad_h2_loc = sign_and_put(store, bad_h2, profiles[HEAD]["domain_prefix"], anchor_priv)
        obj_store.put_bytes(canonicalize(bad_h2_signed))
        with pytest.raises(VerifiedAdminError, match="Ed25519 signature verification failed"):
            verified_install_installation(
                conn, pins=pins, config_bytes=config_bytes, store=obj_store,
                head_locator=bad_h2_loc, checkpoint_locator=ckpt_loc,
            )

        # 4. Tampered CHECKPOINT signature rejected before DB
        bad_ckpt = {**ckpt_obj, "integrity": {**ckpt_obj["integrity"], "signature_base64": _flip_sig_bit(ckpt_obj["integrity"]["signature_base64"])}}
        bad_ckpt_loc = make_locator(bad_ckpt["$schema"], canonicalize(bad_ckpt))
        obj_store.put_bytes(canonicalize(bad_ckpt))
        with pytest.raises(VerifiedAdminError, match="Ed25519 signature verification failed"):
            verified_install_installation(
                conn, pins=pins, config_bytes=config_bytes, store=obj_store,
                head_locator=head_loc, checkpoint_locator=bad_ckpt_loc,
            )
        assert server.commits == 0

        # 5. Valid Ed25519 verified install commits
        assert verified_install_installation(
            conn, pins=pins, config_bytes=config_bytes, store=obj_store,
            head_locator=head_loc, checkpoint_locator=ckpt_loc, last_clock_lower_utc=DEFAULT_NOW,
        ) == (1, 0)
        assert server.commits == 1

        # 6. Build valid Epoch 2 chain + test negative publish checks before valid publish
        common = {
            "trust_anchor_id": world["config"]["trust_anchor_id"],
            "cell_id": pins.cell_id,
            "issued_at_utc": DEFAULT_ISSUED,
            "valid_until_utc": DEFAULT_UNTIL,
            "maximum_age_seconds": 600,
            "signer_key_id": anchor_kid,
        }
        state2_u = build_current_key_state(
            {**common, "epoch": 2, "registry_locator": reg_loc, "predecessor_state_locator": state_loc},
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

        # Skipped epoch (1 -> 3) rejected before DB
        state3_u = build_current_key_state(
            {**common, "epoch": 3, "registry_locator": reg_loc, "predecessor_state_locator": state2_loc},
            store=store,
        )
        state3, state3_loc = sign_and_put(store, state3_u, profiles[STATE]["domain_prefix"], anchor_priv)
        head3_u = build_current_key_state_head(
            {**common, "epoch": 3, "current_state_locator": state3_loc, "predecessor_head_locator": head2_loc},
            store=store,
        )
        head3, head3_loc = sign_and_put(store, head3_u, profiles[HEAD]["domain_prefix"], anchor_priv)
        ckpt3, ckpt3_loc = sign_and_put(
            store, build_key_state_checkpoint({**common, "highest_seen_epoch": 3, "head_digest": head3_loc["content_digest"]}),
            profiles[CHECKPOINT]["domain_prefix"], anchor_priv,
        )
        obj_store.put_bytes(canonicalize(state3))
        obj_store.put_bytes(canonicalize(head3))
        obj_store.put_bytes(canonicalize(ckpt3))
        with pytest.raises(VerifiedAdminError, match="strictly by \\+1"):
            verified_publish_key_state(
                conn, pins=pins, config_bytes=config_bytes, store=obj_store,
                expected_head_locator=head_loc, new_head_locator=head3_loc, new_checkpoint_locator=ckpt3_loc,
            )

        # Bad checkpoint digest binding rejected before DB
        with pytest.raises(VerifiedAdminError, match="checkpoint must bind"):
            verified_publish_key_state(
                conn, pins=pins, config_bytes=config_bytes, store=obj_store,
                expected_head_locator=head_loc, new_head_locator=head2_loc, new_checkpoint_locator=ckpt3_loc,
            )
        assert server.commits == 1

        # Valid Epoch 2 publish succeeds
        assert verified_publish_key_state(
            conn, pins=pins, config_bytes=config_bytes, store=obj_store,
            expected_head_locator=head_loc, new_head_locator=head2_loc, new_checkpoint_locator=ckpt2_loc,
        ) is True
        assert server.commits == 2
    finally:
        conn.close()
