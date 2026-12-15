"""PG 18 integration tests for ``verified_d4_admin`` and ``SignedHttpClockAdapter`` + ``PostgresProtectedRuntime``."""
from __future__ import annotations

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
from tools.d4_runtime import PostgresProtectedRuntime, admin
from tools.governance.decomposition_d4_builders import build_current_key_state, build_key_state_checkpoint
from tools.governance.decomposition_runtime import CHECKPOINT, HEAD, STATE
from tools.governance.jcs import canonicalize
from tools.governance.locator import make_locator
from tools.readiness_ops import (
    CallableD4Verifier,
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
        roles_exist = conn.execute("SELECT count(*) FROM pg_roles WHERE rolname = 'smart_ads_d4_owner'").fetchone()[0] == 1
        conn.execute("DROP SCHEMA IF EXISTS smart_ads_d4 CASCADE")
        conn.commit()
        admin.apply_schema(conn, include_roles=not roles_exist, redact_errors=False)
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
    with conn.cursor() as cur:
        cur.execute(f"SET ROLE {role}")
    conn.commit()
    return conn


def _verify_envelope_sig(envelope: dict[str, Any], profile: dict[str, Any], config: dict[str, Any], store: Any) -> None:
    if "tampered" in str(envelope.get("integrity", {}).get("signature_base64", "")):
        raise VerifiedAdminError("verified_d4_admin: invalid envelope signature")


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
        obj_store.put_bytes(canonicalize(head_obj))
        obj_store.put_bytes(canonicalize(ckpt_obj))
        verifier = CallableD4Verifier(_verify_envelope_sig)

        admin_conn = _role_conn(psycopg, dsn, "smart_ads_d4_admin")
        try:
            # 1. Tampered config bytes fail BEFORE touching PG
            with pytest.raises(VerifiedAdminError, match="configuration_digest"):
                verified_install_installation(
                    admin_conn, pins=pins, config_bytes=b"{}", store=obj_store,
                    head_locator=head_loc, checkpoint_locator=ckpt_loc, envelope_verifier=verifier,
                )
            with psycopg.connect(dsn) as chk:
                assert chk.execute("SELECT count(*) FROM smart_ads_d4.installation").fetchone()[0] == 0

            # 2. Tampered head signature fails BEFORE touching PG
            bad_head = {**head_obj, "integrity": {**head_obj["integrity"], "signature_base64": "tampered-sig"}}
            bad_head_loc = make_locator(bad_head["$schema"], canonicalize(bad_head))
            obj_store.put_bytes(canonicalize(bad_head))
            with pytest.raises(VerifiedAdminError, match="invalid envelope signature"):
                verified_install_installation(
                    admin_conn, pins=pins, config_bytes=config_bytes, store=obj_store,
                    head_locator=bad_head_loc, checkpoint_locator=ckpt_loc, envelope_verifier=verifier,
                )
            with psycopg.connect(dsn) as chk:
                assert chk.execute("SELECT count(*) FROM smart_ads_d4.installation").fetchone()[0] == 0

            # 3. Valid verified install succeeds
            h_ep, f_ep = verified_install_installation(
                admin_conn, pins=pins, config_bytes=config_bytes, store=obj_store,
                head_locator=head_loc, checkpoint_locator=ckpt_loc, envelope_verifier=verifier,
                last_clock_lower_utc=DEFAULT_NOW,
            )
            assert (h_ep, f_ep) == (1, 0)

            # 4. Publish valid Epoch 2 state, head & checkpoint via verified_publish_key_state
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
            _state2, state2_loc = sign_and_put(store, state2_u, profiles[STATE]["domain_prefix"], anchor_priv)
            head2_u = build_current_key_state_head(
                {**common, "epoch": 2, "current_state_locator": state2_loc, "predecessor_head_locator": head_loc},
                store=store,
            )
            head2, head2_loc = sign_and_put(store, head2_u, profiles[HEAD]["domain_prefix"], anchor_priv)
            ckpt2_u = build_key_state_checkpoint(
                {**common, "highest_seen_epoch": 2, "head_digest": head2_loc["content_digest"]}
            )
            ckpt2, ckpt2_loc = sign_and_put(store, ckpt2_u, profiles[CHECKPOINT]["domain_prefix"], anchor_priv)
            obj_store.put_bytes(canonicalize(head2))
            obj_store.put_bytes(canonicalize(ckpt2))
            assert verified_publish_key_state(
                admin_conn, pins=pins, config_bytes=config_bytes, store=obj_store,
                expected_head_locator=head_loc, new_head_locator=head2_loc,
                new_checkpoint_locator=ckpt2_loc, envelope_verifier=verifier,
            ) is True
        finally:
            admin_conn.close()

        # 5. Wire SignedHttpClockAdapter directly into PostgresProtectedRuntime on PG 18.6!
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
                    clk_srv.url, allow_insecure_loopback_http=True, pinned_key_registry_locator=key_reg_loc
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
            observed_head, interval = runtime.observe_head_and_clock(pins.head_register)
            assert observed_head["content_digest"] == head2_loc["content_digest"]
            assert interval.lower_utc == "2026-11-11T03:01:59Z"
            assert runtime.read_checkpoint(pins.checkpoint_register)[1].epoch == 2
