"""PG 18 integration tests for ``verified_d4_admin`` + ``SignedHttpClockAdapter`` + ``PostgresProtectedRuntime``."""
from __future__ import annotations

import base64
from collections.abc import Iterator
from contextlib import contextmanager
import os
from pathlib import Path
from typing import Any

import pytest

from smart_ads.adapters.storage import InMemoryCellObjectStore
from smart_ads.contracts import canonicalize_jcs
from tests._signed_read import DeterministicDomainP1Verifier, _KEY_ID, _TEST_MAC_SECRET
from tests.governance._decomposition_b2_fixtures import (
    DEFAULT_ISSUED,
    DEFAULT_NOW,
    DEFAULT_UNTIL,
    build_current_key_state_head,
    build_ephemeral_b2_world,
    sign_and_put,
)
from tests.readiness_ops.test_authenticated_clock import _ClockServer, _signed_clock_envelope
from tools.d4_runtime import PostgresProtectedRuntime, ProtectedRuntimeError, admin
from tools.governance.decomposition_d4_builders import build_current_key_state, build_key_state_checkpoint
from tools.governance.decomposition_runtime import CHECKPOINT, HEAD, STATE, Floor
from tools.governance.jcs import canonicalize
from tools.governance.locator import make_locator
from tools.readiness_ops import (
    AuthenticatedClockError,
    SignedHttpClockAdapter,
    SignedHttpClockConfig,
    VerifiedAdminError,
    verified_install_installation,
    verified_publish_key_state,
)

DSN_ENV = "SMART_ADS_TEST_POSTGRES_DSN"
REQUIRE_ENV = "SMART_ADS_REQUIRE_POSTGRES"
CONFIRM_DB_ENV = "SMART_ADS_TEST_PG_CONFIRM_DB"
TEST_SCHEMA_COMMENT = "smart_ads_d4 DISPOSABLE TEST FIXTURE"


def _flip_sig_bit(b64_sig: str) -> str:
    raw = bytearray(base64.b64decode(b64_sig))
    raw[0] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


def _require_psycopg() -> tuple[str, Any]:
    dsn = os.environ.get(DSN_ENV)
    if not dsn:
        if os.environ.get(REQUIRE_ENV) == "1":
            pytest.fail(f"{DSN_ENV} not set")
        pytest.skip(f"{DSN_ENV} not set: real PostgreSQL tests are opt-in")
    try:
        import psycopg  # noqa: PLC0415 - lazy optional driver, absent on non-PG shards
    except ImportError:
        if os.environ.get(REQUIRE_ENV) == "1":
            pytest.fail("psycopg is not installed")
        pytest.skip("psycopg is not installed")
    return dsn, psycopg


@contextmanager
def _pg_d4_schema() -> Iterator[tuple[str, Any]]:
    dsn, psycopg = _require_psycopg()
    confirmed = os.environ.get(CONFIRM_DB_ENV, "")
    with psycopg.connect(dsn) as conn:
        db_name = conn.execute("SELECT current_database()").fetchone()[0]
        if not confirmed.startswith("smart_ads_test_") or db_name != confirmed:
            pytest.fail("readiness_ops PG tests require disposable smart_ads_test_* DB")
        major = int(conn.execute("SHOW server_version_num").fetchone()[0]) // 10000
        if major != 18:
            pytest.fail(f"expected PostgreSQL 18, got major={major}")
        comment_row = conn.execute(
            "SELECT obj_description(oid, 'pg_namespace') FROM pg_namespace WHERE nspname = 'smart_ads_d4'"
        ).fetchone()
        if comment_row is not None and comment_row[0] != TEST_SCHEMA_COMMENT:
            pytest.fail("refusing to drop smart_ads_d4 schema not owned by test fixture")
        conn.execute("DROP SCHEMA IF EXISTS smart_ads_d4 CASCADE")
        conn.commit()
        admin.apply_schema(conn, include_roles=True, redact_errors=False)
        conn.execute(f"COMMENT ON SCHEMA smart_ads_d4 IS '{TEST_SCHEMA_COMMENT}'")
        conn.commit()
    try:
        yield dsn, psycopg
    finally:
        with psycopg.connect(dsn) as cleanup:
            cleanup.execute("DROP SCHEMA IF EXISTS smart_ads_d4 CASCADE")
            cleanup.commit()


def _role_conn(psycopg: Any, dsn: str, role: str) -> Any:
    conn = psycopg.connect(dsn)
    try:
        with conn.cursor() as cur:
            cur.execute(f"SET ROLE {role}")
        conn.commit()
    except Exception:
        conn.close()
        raise
    return conn


def test_pg18_verified_d4_admin_and_signed_http_clock_end_to_end(tmp_path: Path) -> None:
    with _pg_d4_schema() as (dsn, psycopg):
        world = build_ephemeral_b2_world(tmp_path, checkpoint_epoch=0)
        pins = world["pins"]
        config_bytes = canonicalize(world["config"])
        store = world["store"]
        anchor_priv, _, anchor_kid = world["anchor_key"]
        profiles = world["profiles"]
        head_obj, head_loc = world["head"]
        ckpt_obj, ckpt_loc = world["checkpoint"]
        state_loc = world["state"][1]

        obj_store = InMemoryCellObjectStore()
        for key in ("registry", "state", "head", "checkpoint"):
            obj_store.put_bytes(canonicalize(world[key][0]))

        admin_conn = _role_conn(psycopg, dsn, "smart_ads_d4_admin")
        try:
            with pytest.raises(VerifiedAdminError, match="configuration_digest"):
                verified_install_installation(
                    admin_conn, pins=pins, config_bytes=b"{}", store=obj_store,
                    head_locator=head_loc, checkpoint_locator=ckpt_loc,
                )

            bad_head = {**head_obj, "integrity": {**head_obj["integrity"], "signature_base64": _flip_sig_bit(head_obj["integrity"]["signature_base64"])}}
            bad_head_loc = make_locator(bad_head["$schema"], canonicalize(bad_head))
            obj_store.put_bytes(canonicalize(bad_head))
            with pytest.raises(VerifiedAdminError, match="Ed25519 signature verification failed"):
                verified_install_installation(
                    admin_conn, pins=pins, config_bytes=config_bytes, store=obj_store,
                    head_locator=bad_head_loc, checkpoint_locator=ckpt_loc,
                )
            with psycopg.connect(dsn) as chk:
                assert chk.execute("SELECT count(*) FROM smart_ads_d4.installation").fetchone()[0] == 0

            assert verified_install_installation(
                admin_conn, pins=pins, config_bytes=config_bytes, store=obj_store,
                head_locator=head_loc, checkpoint_locator=ckpt_loc, last_clock_lower_utc=DEFAULT_NOW,
            ) == (1, 0)

            clk_store = InMemoryCellObjectStore()
            key_reg_loc = clk_store.put_json_artifact(
                "smart_ads/key_authorization_registry/v1",
                {"$schema": "smart_ads/key_authorization_registry/v1", "keys": [_KEY_ID]},
            )
            p1_verifier = DeterministicDomainP1Verifier(secret=_TEST_MAC_SECRET)
            with _ClockServer() as clk_srv:
                clk_srv.state.payload = canonicalize_jcs(
                    _signed_clock_envelope(clk_store, key_reg_loc, now_utc="2026-11-11T03:02:00.000000Z", uncertainty_ms=500)
                )
                clock_adapter = SignedHttpClockAdapter(
                    SignedHttpClockConfig(
                        clk_srv.url, allow_insecure_loopback_http=True, pinned_key_registry_locator=key_reg_loc,
                        require_challenge_nonce=False,  # static attestation bytes cannot echo a nonce
                    ),
                    store=clk_store,
                    signature_verifier=p1_verifier,
                )
                runtime = PostgresProtectedRuntime(
                    lambda: _role_conn(psycopg, dsn, "smart_ads_d4_runtime"),
                    pins,
                    clock_provider=clock_adapter.sample_interval,
                    clock_mode="signed_http_clock_non_production",
                )
                obs_head0, interval0 = runtime.observe_head_and_clock(pins.head_register)
                assert obs_head0["content_digest"] == head_loc["content_digest"]
                assert interval0.lower_utc == "2026-11-11T03:01:59Z"
                _ckpt0, floor0 = runtime.read_checkpoint(pins.checkpoint_register)
                assert floor0.epoch == 0
                floor1 = Floor(epoch=1, head_digest=head_loc["content_digest"], version="v:next")
                assert runtime.compare_and_swap(pins.checkpoint_register, floor0, floor1, pins.head_register, head_loc) is True
                with psycopg.connect(dsn) as chk:
                    wm = chk.execute("SELECT last_clock_lower_utc FROM smart_ads_d4.installation").fetchone()[0]
                    assert wm == "2026-11-11T03:01:59Z"

                # Backward clock jump rejected at BOTH SignedHttpClockAdapter and PG watermark layers
                clk_srv.state.payload = canonicalize_jcs(
                    _signed_clock_envelope(clk_store, key_reg_loc, now_utc="2026-11-11T03:01:00.000000Z", uncertainty_ms=500)
                )
                with pytest.raises(AuthenticatedClockError, match="regressed monotonically"):
                    clock_adapter.sample_attestation()
                with pytest.raises(ProtectedRuntimeError, match="authenticated clock unavailable"):
                    runtime.observe_head_and_clock(pins.head_register)

                # Fresh clock adapter + fresh runtime still rejects against persisted PG watermark (03:01:59Z)
                fresh_adapter = SignedHttpClockAdapter(
                    SignedHttpClockConfig(
                        clk_srv.url, allow_insecure_loopback_http=True, pinned_key_registry_locator=key_reg_loc,
                        require_challenge_nonce=False,  # static attestation bytes cannot echo a nonce
                    ),
                    store=clk_store,
                    signature_verifier=p1_verifier,
                )
                fresh_runtime = PostgresProtectedRuntime(
                    lambda: _role_conn(psycopg, dsn, "smart_ads_d4_runtime"),
                    pins,
                    clock_provider=fresh_adapter.sample_interval,
                    clock_mode="signed_http_clock_non_production",
                )
                with pytest.raises(ProtectedRuntimeError, match="clock precedes persisted floor"):
                    fresh_runtime.observe_head_and_clock(pins.head_register)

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

                bad_ckpt2 = {**ckpt2, "integrity": {**ckpt2["integrity"], "signature_base64": _flip_sig_bit(ckpt2["integrity"]["signature_base64"])}}
                bad_ckpt2_loc = make_locator(bad_ckpt2["$schema"], canonicalize(bad_ckpt2))
                obj_store.put_bytes(canonicalize(bad_ckpt2))
                with pytest.raises(VerifiedAdminError, match="Ed25519 signature verification failed"):
                    verified_publish_key_state(
                        admin_conn, pins=pins, config_bytes=config_bytes, store=obj_store,
                        expected_head_locator=head_loc, new_head_locator=head2_loc, new_checkpoint_locator=bad_ckpt2_loc,
                    )

                assert verified_publish_key_state(
                    admin_conn, pins=pins, config_bytes=config_bytes, store=obj_store,
                    expected_head_locator=head_loc, new_head_locator=head2_loc, new_checkpoint_locator=ckpt2_loc,
                ) is True

                clk_srv.state.payload = canonicalize_jcs(
                    _signed_clock_envelope(clk_store, key_reg_loc, now_utc="2026-11-11T03:03:00.000000Z", uncertainty_ms=500)
                )
                observed_head, interval = runtime.observe_head_and_clock(pins.head_register)
                assert observed_head["content_digest"] == head2_loc["content_digest"]
                assert interval.lower_utc == "2026-11-11T03:02:59Z"
                assert runtime.read_checkpoint(pins.checkpoint_register)[1].epoch == 2
        finally:
            admin_conn.close()
