"""Real PostgreSQL 18 restore and exit drills (`R-01`, `R-06`, `R-07`, ADR-0002 §§7.5, 9)."""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
from typing import Any
import uuid

import pytest

from smart_ads.contracts.jcs import canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError
from tests.catalog_runtime._support import BackendSpec, make_service, new_fs_world
from tests.d4_runtime._harness import NOW, constant_clock
from tests.governance._decomposition_b2_fixtures import DEFAULT_NOW, build_ephemeral_b2_world
from tests.provider_runtime._support import ProviderBackendSpec, open_ledger
from tests.provider_runtime._world import T_EXEC, T_FIN, build_world, make_clock
from tools.catalog_runtime import POSTGRESQL_DIALECT as CAT_PG_DIALECT, CatalogLedger
from tools.d4_runtime import NOT_INSTALLED, admin, open_protected_runtime
from tools.governance.decomposition_runtime import Floor
from tools.provider_runtime.backends import apply_pg_migrations
from tools.provider_runtime.executor import execute_live_call
from tools.provider_runtime.ports import ReservationRefusedError
from tools.provider_runtime.reservation_ledger import PHASE_CLAIMED
from tools.runtime_ops import (
    RestoreVerificationError,
    SchemaInventoryDigest,
    build_restore_drill_report,
    compute_schema_inventory,
    read_pg_system_identifier,
    verify_catalog_post_restore,
    verify_d4_post_restore,
    verify_inventory_parity,
    verify_provider_post_restore,
)

DSN_ENV = "SMART_ADS_TEST_POSTGRES_DSN"
TARGET_DSN_ENV = "SMART_ADS_TEST_POSTGRES_TARGET_DSN"
REQUIRE_ENV = "SMART_ADS_REQUIRE_POSTGRES"
BIN_DIR_ENV = "SMART_ADS_TEST_PG_BIN_DIR"
_PG18_VERSION_RE = re.compile(r"\(PostgreSQL\)\s+18(?:\.|\b)")
_SENSITIVE_CONN_KEYS = ("host", "hostaddr", "port", "user", "password", "dbname", "passfile", "sslkey")


def _require_or_skip(reason: str) -> None:
    if os.environ.get(REQUIRE_ENV) == "1":
        pytest.fail(reason)
    pytest.skip(reason)


def _require_pg_module() -> Any:
    try:
        import psycopg  # noqa: PLC0415
    except ImportError:
        _require_or_skip("psycopg is not installed on this host")
    return psycopg


def _require_dsn(env_name: str) -> str:
    dsn = os.environ.get(env_name)
    if not dsn:
        _require_or_skip(f"{env_name} not set: disposable PostgreSQL 18 instance not provided")
    return dsn


def _find_pg_tool(name: str) -> str:
    bin_dir = os.environ.get(BIN_DIR_ENV)
    if bin_dir:
        candidate = Path(bin_dir) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    found = shutil.which(name)
    if not found:
        _require_or_skip(f"{name} CLI not available on PATH or {BIN_DIR_ENV}")
    return str(found)


def _require_pg18_clis() -> tuple[str, str]:
    pg_dump = _find_pg_tool("pg_dump")
    pg_restore = _find_pg_tool("pg_restore")
    for name, tool in (("pg_dump", pg_dump), ("pg_restore", pg_restore)):
        ver = subprocess.run(
            [tool, "--version"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15, check=False,
        )
        if ver.returncode != 0 or _PG18_VERSION_RE.search(ver.stdout) is None:
            _require_or_skip(
                f"PostgreSQL 18 {name} CLI required (rc={ver.returncode}): "
                f"stdout={ver.stdout.strip()!r} stderr={ver.stderr.strip()!r}"
            )
    return pg_dump, pg_restore


def _make_db_dsn(psycopg: Any, base_dsn: str, dbname: str) -> str:
    params = psycopg.conninfo.conninfo_to_dict(base_dsn)
    params["dbname"] = dbname
    return psycopg.conninfo.make_conninfo(**params)


def _redact_cli_stderr(psycopg: Any, dsn: str, stderr: bytes) -> str:
    text = stderr.decode("utf-8", errors="replace").replace(dsn, "<redacted>")
    try:
        info = psycopg.conninfo.conninfo_to_dict(dsn)
    except Exception:  # noqa: BLE001
        info = {}
    for key in _SENSITIVE_CONN_KEYS:
        val = info.get(key)
        if isinstance(val, str) and len(val) >= 2:
            text = text.replace(val, f"<{key}>")
    return re.sub(r"password=\S+", "password=<redacted>", text)


def _ensure_d4_roles(psycopg: Any, dsn: str) -> None:
    with psycopg.connect(dsn, autocommit=False) as conn:
        with conn.cursor() as cur:
            cur.execute(admin.read_sql(admin.ROLES_FILE))
        conn.commit()


@contextmanager
def _disposable_database(base_dsn: str) -> Iterator[str]:
    psycopg = _require_pg_module()
    db_name = f"restore_drill_{uuid.uuid4().hex[:16]}"
    with psycopg.connect(base_dsn, autocommit=True) as admin_conn:
        major = int(admin_conn.execute("SHOW server_version_num").fetchone()[0]) // 10000
        if major != 18:
            pytest.fail(f"expected disposable PostgreSQL 18, got major version {major}")
        admin_conn.execute(f"CREATE DATABASE {db_name} ENCODING 'UTF8'")
        try:
            yield _make_db_dsn(psycopg, base_dsn, db_name)
        finally:
            admin_conn.execute(f"DROP DATABASE IF EXISTS {db_name} WITH (FORCE)")


def _run_pg_dump_and_restore(
    *, source_dsn: str, target_dsn: str, schema: str, preserve_ownership: bool,
) -> None:
    psycopg = _require_pg_module()
    pg_dump, pg_restore = _require_pg18_clis()
    dump_cmd = [pg_dump, "--format=custom", "--strict-names", f"--schema={schema}"]
    restore_cmd = [pg_restore, "--format=custom", "--single-transaction", "--exit-on-error"]
    if not preserve_ownership:
        dump_cmd.extend(["--no-owner", "--no-privileges"])
        restore_cmd.extend(["--no-owner", "--no-privileges"])
    dump_cmd.append(f"--dbname={source_dsn}")
    restore_cmd.append(f"--dbname={target_dsn}")

    dumped = subprocess.run(dump_cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=120, check=False)
    if dumped.returncode != 0:
        err = _redact_cli_stderr(psycopg, source_dsn, dumped.stderr)
        pytest.fail(f"pg_dump failed for schema {schema} (rc={dumped.returncode}): {err}")
    restored = subprocess.run(restore_cmd, input=dumped.stdout, capture_output=True, timeout=120, check=False)
    if restored.returncode != 0:
        err = _redact_cli_stderr(psycopg, target_dsn, restored.stderr)
        pytest.fail(f"pg_restore failed for schema {schema} (rc={restored.returncode}): {err}")


@dataclass(frozen=True)
class _SeededWorld:
    d4_pins: Any
    d4_head_locator: dict[str, Any]
    d4_floor_epoch: int
    d4_floor_digest: str
    cat_schema: str
    cat_store_root: Path
    cat_epoch0_digest: str
    cat_head_digest: str
    cat_head_epoch: int
    cat_cut_id: str
    prov_schema: str
    prov_consumed_loc: Any
    prov_in_doubt_loc: Any
    prov_reserved_loc: Any


def _autocommit_connect(psycopg: Any, dsn: str, schema: str | None = None) -> Any:
    if schema is None:
        return psycopg.connect(dsn, autocommit=True)
    return psycopg.connect(dsn, autocommit=True, options=f"-c search_path={schema}")


def _d4_role_connect(psycopg: Any, dsn: str, role: str) -> Any:
    conn = psycopg.connect(dsn, autocommit=False)
    try:
        with conn.cursor() as cur:
            cur.execute(f"SET ROLE {role}")
        conn.commit()
        return conn
    except BaseException:
        conn.close()
        raise


def _seed_all_three_runtimes(source_db_dsn: str, tmp_path: Path) -> _SeededWorld:
    psycopg = _require_pg_module()
    _ensure_d4_roles(psycopg, source_db_dsn)

    # 1) D4 schema + floor advance to epoch 1 / v:2
    d4_world = build_ephemeral_b2_world(tmp_path / "d4_src", checkpoint_epoch=0)
    pins = d4_world["pins"]
    config_bytes = canonicalize_jcs(d4_world["config"])
    with psycopg.connect(source_db_dsn, autocommit=False) as super_conn:
        admin.apply_schema(super_conn, include_roles=False)
    with _d4_role_connect(psycopg, source_db_dsn, "smart_ads_d4_admin") as adm_conn:
        admin.install_installation(
            adm_conn, pins=pins, config_bytes=config_bytes, head_locator=d4_world["head"][1],
            key_head_epoch=d4_world["head"][0]["epoch"], checkpoint_locator=d4_world["checkpoint"][1],
            floor_epoch=0, floor_head_digest=None, last_clock_lower_utc=DEFAULT_NOW,
        )
    d4_rt = open_protected_runtime(
        connection_factory=lambda: _d4_role_connect(psycopg, source_db_dsn, "smart_ads_d4_runtime"),
        pins=pins,
        clock_provider=constant_clock(),
    )
    assert d4_rt is not NOT_INSTALLED
    head_digest = d4_world["head"][1]["content_digest"]
    assert d4_rt.compare_and_swap(
        pins.checkpoint_register, Floor(0, None, "v:1"), Floor(1, head_digest, "v:2"),
        pins.head_register, d4_world["head"][1],
    ) is True

    # 2) Catalog schema + committed cut + published snapshot
    cat_schema = f"cat_drill_{uuid.uuid4().hex[:10]}"
    cat_store_root = tmp_path / "cat_store"
    with _autocommit_connect(psycopg, source_db_dsn) as conn:
        conn.execute(f"CREATE SCHEMA {cat_schema}")
    cat_spec = BackendSpec("postgresql", source_db_dsn, cat_schema)
    CatalogLedger(lambda: _autocommit_connect(psycopg, source_db_dsn, cat_schema), CAT_PG_DIALECT).install_schema()
    cat_world = new_fs_world(cat_store_root)
    _, gen_loc = cat_world.build_genesis_generation(tag="drill")
    cat_svc = make_service(cat_spec, cat_store_root, cat_world.epoch0_loc.content_digest)
    cat_svc.install_genesis()
    cat_cut_id = "cut:drill-001"
    cut_res = cat_svc.commit_partition_cut(
        cut_id=cat_cut_id, cas_linearization_id="lin:drill-001", committed_at_utc="2026-12-14T00:00:00Z",
        expected_old_catalog_locator=cat_world.epoch0_loc, expected_old_catalog_epoch=0,
        generation_manifest_locator=gen_loc, new_catalog_id="catalog:drill-001",
        genesis_record_locator=cat_world.genesis_loc,
    )
    cat_svc.publish_dataset_snapshot(
        cut_id=cat_cut_id, snapshot_id="snapshot:drill-001", created_at="2026-12-14T00:01:00Z",
    )

    # 3) Provider schema + consumed + in_doubt + reserved rows
    prov_schema = f"prov_drill_{uuid.uuid4().hex[:10]}"
    with _autocommit_connect(psycopg, source_db_dsn) as conn:
        conn.execute(f"CREATE SCHEMA {prov_schema}")
    apply_pg_migrations(lambda: _autocommit_connect(psycopg, source_db_dsn, prov_schema))
    prov_spec = ProviderBackendSpec("postgresql", source_db_dsn, prov_schema)

    w_con = build_world(prov_spec, nonce="drill-consumed", clocks=(make_clock(T_EXEC), make_clock(T_FIN)))
    loc_consumed = w_con.reserve()
    execute_live_call(
        executor=w_con.executor, bundle=w_con.bundle, call_side=w_con.call_side,
        reservation_locator=loc_consumed, inventory_port=w_con.inventory(),
    )

    w_id = build_world(prov_spec, nonce="drill-indoubt")
    loc_indoubt = w_id.reserve()
    row_id = w_id.ledger.get(loc_indoubt)
    assert row_id is not None
    w_id.ledger.claim(row_id.key)
    w_id.ledger.mark_in_doubt(
        row_id.key, reason="ambiguous_external_effect", failure_code="drill_indoubt", phases=(PHASE_CLAIMED,),
    )

    w_res = build_world(prov_spec, nonce="drill-reserved")
    loc_reserved = w_res.reserve()

    return _SeededWorld(
        d4_pins=pins,
        d4_head_locator=d4_world["head"][1],
        d4_floor_epoch=1,
        d4_floor_digest=head_digest,
        cat_schema=cat_schema,
        cat_store_root=cat_store_root,
        cat_epoch0_digest=cat_world.epoch0_loc.content_digest,
        cat_head_digest=cut_res[1].content_digest,
        cat_head_epoch=1,
        cat_cut_id=cat_cut_id,
        prov_schema=prov_schema,
        prov_consumed_loc=loc_consumed,
        prov_in_doubt_loc=loc_indoubt,
        prov_reserved_loc=loc_reserved,
    )


def _inventories_for_db(psycopg: Any, db_dsn: str, seeded: _SeededWorld) -> tuple[SchemaInventoryDigest, ...]:
    return (
        compute_schema_inventory(
            lambda: _autocommit_connect(psycopg, db_dsn), runtime_kind="d4", schema_name="smart_ads_d4",
        ),
        compute_schema_inventory(
            lambda: _autocommit_connect(psycopg, db_dsn), runtime_kind="catalog", schema_name=seeded.cat_schema,
        ),
        compute_schema_inventory(
            lambda: _autocommit_connect(psycopg, db_dsn), runtime_kind="provider", schema_name=seeded.prov_schema,
        ),
    )


def _verify_restored_invariants(
    psycopg: Any, target_db_dsn: str, seeded: _SeededWorld, store_root: Path, *, probe_mutations: bool,
) -> tuple[bool, bool, bool]:
    d4_rt = open_protected_runtime(
        connection_factory=lambda: _d4_role_connect(psycopg, target_db_dsn, "smart_ads_d4_runtime"),
        pins=seeded.d4_pins,
        clock_provider=constant_clock(NOW),
    )
    assert d4_rt is not NOT_INSTALLED
    verify_d4_post_restore(
        d4_rt,
        expected_head_locator=seeded.d4_head_locator,
        expected_floor_epoch=seeded.d4_floor_epoch,
        expected_floor_head_digest=seeded.d4_floor_digest,
    )
    if probe_mutations:
        with psycopg.connect(target_db_dsn, autocommit=True) as super_conn:
            with pytest.raises(psycopg.DatabaseError, match="never deleted or truncated"):
                super_conn.execute("DELETE FROM smart_ads_d4.installation")
        assert d4_rt.compare_and_swap(
            seeded.d4_pins.checkpoint_register,
            Floor(1, seeded.d4_floor_digest, "v:2"),
            Floor(1, seeded.d4_floor_digest, "v:3"),
            seeded.d4_pins.head_register,
            seeded.d4_head_locator,
        ) is True

    cat_svc = make_service(BackendSpec("postgresql", target_db_dsn, seeded.cat_schema), store_root, seeded.cat_epoch0_digest)
    cut_count = verify_catalog_post_restore(
        cat_svc, expected_head_digest=seeded.cat_head_digest, expected_head_epoch=seeded.cat_head_epoch,
        published_cut_ids=(seeded.cat_cut_id,),
    )
    assert cut_count == 1

    prov_spec = ProviderBackendSpec("postgresql", target_db_dsn, seeded.prov_schema)
    prov_ledger = open_ledger(prov_spec)
    counts = verify_provider_post_restore(
        prov_ledger,
        expected_consumed=(seeded.prov_consumed_loc,),
        expected_in_doubt=(seeded.prov_in_doubt_loc,),
        expected_reserved=(seeded.prov_reserved_loc,),
    )
    assert counts == {"consumed": 1, "in_doubt": 1, "reserved": 1}
    if probe_mutations:
        w_dup = build_world(prov_spec, nonce="drill-consumed")
        with pytest.raises(ReservationRefusedError, match="reservation_conflict"):
            w_dup.reserve()
        with _autocommit_connect(psycopg, target_db_dsn, seeded.prov_schema) as pconn:
            with pytest.raises(psycopg.errors.CheckViolation):
                pconn.execute("TRUNCATE TABLE reservation CASCADE")
    return True, True, True


def test_r01_pg_dump_restore_all_three_runtimes_preserves_digests_and_invariants(tmp_path: Path) -> None:
    base_dsn = _require_dsn(DSN_ENV)
    _require_pg18_clis()
    psycopg = _require_pg_module()

    with _disposable_database(base_dsn) as src_dsn, _disposable_database(base_dsn) as dst_dsn:
        seeded = _seed_all_three_runtimes(src_dsn, tmp_path)
        src_invs = _inventories_for_db(psycopg, src_dsn, seeded)

        t0 = time.monotonic()
        _run_pg_dump_and_restore(source_dsn=src_dsn, target_dsn=dst_dsn, schema="smart_ads_d4", preserve_ownership=True)
        _run_pg_dump_and_restore(source_dsn=src_dsn, target_dsn=dst_dsn, schema=seeded.cat_schema, preserve_ownership=False)
        _run_pg_dump_and_restore(source_dsn=src_dsn, target_dsn=dst_dsn, schema=seeded.prov_schema, preserve_ownership=False)
        dst_invs = _inventories_for_db(psycopg, dst_dsn, seeded)
        rto_ms = max(1, int((time.monotonic() - t0) * 1000))

        sys_id = read_pg_system_identifier(lambda: _autocommit_connect(psycopg, dst_dsn))
        d4_ok, cat_ok, prov_ok = _verify_restored_invariants(
            psycopg, dst_dsn, seeded, seeded.cat_store_root, probe_mutations=False,
        )
        report = build_restore_drill_report(
            drill_id="R-01",
            source_system_id=sys_id,
            target_system_id=sys_id,
            rto_ms=rto_ms,
            source_inventories=src_invs,
            target_inventories=dst_invs,
            d4_verified=d4_ok,
            catalog_verified=cat_ok,
            provider_verified=prov_ok,
        )
        assert b"host=" not in report.canonical_json()

        # Probe restored DB runtime guards/CAS, mutate 1 row, then add column drift: all must fail closed.
        _verify_restored_invariants(psycopg, dst_dsn, seeded, seeded.cat_store_root, probe_mutations=True)
        with _autocommit_connect(psycopg, dst_dsn, seeded.prov_schema) as mut_conn:
            mut_conn.execute(
                "UPDATE reservation SET failure_code = 'tampered' WHERE nonce = 'drill-reserved'",
            )
        mut_invs = _inventories_for_db(psycopg, dst_dsn, seeded)
        with pytest.raises(RestoreVerificationError, match="table count or digest mismatch"):
            verify_inventory_parity(src_invs[2], mut_invs[2])

        with _autocommit_connect(psycopg, dst_dsn, seeded.prov_schema) as drift_conn:
            drift_conn.execute("ALTER TABLE reservation ADD COLUMN extra_drift TEXT")
        with pytest.raises(RestoreVerificationError, match="table columns missing or drifted"):
            compute_schema_inventory(
                lambda: _autocommit_connect(psycopg, dst_dsn), runtime_kind="provider", schema_name=seeded.prov_schema,
            )


def test_r06_catalog_cross_store_verification_after_restore_and_corrupted_store_fails_closed(tmp_path: Path) -> None:
    base_dsn = _require_dsn(DSN_ENV)
    _require_pg18_clis()
    psycopg = _require_pg_module()

    with _disposable_database(base_dsn) as src_dsn, _disposable_database(base_dsn) as dst_dsn:
        cat_schema = f"cat_r06_{uuid.uuid4().hex[:10]}"
        store_src = tmp_path / "r06_store"
        with _autocommit_connect(psycopg, src_dsn) as conn:
            conn.execute(f"CREATE SCHEMA {cat_schema}")
        CatalogLedger(lambda: _autocommit_connect(psycopg, src_dsn, cat_schema), CAT_PG_DIALECT).install_schema()
        cat_world = new_fs_world(store_src)
        _, gen_loc = cat_world.build_genesis_generation(tag="r06")
        svc_src = make_service(BackendSpec("postgresql", src_dsn, cat_schema), store_src, cat_world.epoch0_loc.content_digest)
        svc_src.install_genesis()
        cut_res = svc_src.commit_partition_cut(
            cut_id="cut:r06", cas_linearization_id="lin:r06", committed_at_utc="2026-12-14T00:00:00Z",
            expected_old_catalog_locator=cat_world.epoch0_loc, expected_old_catalog_epoch=0,
            generation_manifest_locator=gen_loc, new_catalog_id="catalog:r06",
            genesis_record_locator=cat_world.genesis_loc,
        )
        _, snap_loc = svc_src.publish_dataset_snapshot(
            cut_id="cut:r06", snapshot_id="snapshot:r06", created_at="2026-12-14T00:01:00Z",
        )

        _run_pg_dump_and_restore(source_dsn=src_dsn, target_dsn=dst_dsn, schema=cat_schema, preserve_ownership=False)
        head_digest = cut_res[1].content_digest

        store_ok = tmp_path / "r06_copy_ok"
        shutil.copytree(store_src, store_ok)
        svc_dst = make_service(BackendSpec("postgresql", dst_dsn, cat_schema), store_ok, cat_world.epoch0_loc.content_digest)
        assert verify_catalog_post_restore(
            svc_dst, expected_head_digest=head_digest, expected_head_epoch=1, published_cut_ids=("cut:r06",),
        ) == 1

        # Missing snapshot object fails R-06 cross-check.
        store_missing_snap = tmp_path / "r06_copy_missing_snap"
        shutil.copytree(store_src, store_missing_snap)
        snap_file = store_missing_snap / "sha256" / snap_loc.content_digest.removeprefix("sha256:")
        snap_file.unlink()
        svc_missing = make_service(
            BackendSpec("postgresql", dst_dsn, cat_schema), store_missing_snap, cat_world.epoch0_loc.content_digest,
        )
        with pytest.raises(RestoreVerificationError, match="cross-check"):
            verify_catalog_post_restore(
                svc_missing, expected_head_digest=head_digest, expected_head_epoch=1, published_cut_ids=("cut:r06",),
            )

        # Corrupted receipt object fails verify_ledger() closed.
        store_bad_receipt = tmp_path / "r06_copy_bad_receipt"
        shutil.copytree(store_src, store_bad_receipt)
        rec_file = store_bad_receipt / "sha256" / cut_res[3].content_digest.removeprefix("sha256:")
        rec_file.chmod(0o600)
        rec_file.write_bytes(b"corrupted-object-bytes")
        svc_corrupt = make_service(
            BackendSpec("postgresql", dst_dsn, cat_schema), store_bad_receipt, cat_world.epoch0_loc.content_digest,
        )
        with pytest.raises(ClosedValidationError, match="SHA-256 mismatch"):
            verify_catalog_post_restore(
                svc_corrupt, expected_head_digest=head_digest, expected_head_epoch=1, published_cut_ids=("cut:r06",),
            )

        # Corrupted head catalog object fails verify_ledger() closed.
        store_bad_head = tmp_path / "r06_copy_bad_head"
        shutil.copytree(store_src, store_bad_head)
        head_file = store_bad_head / "sha256" / head_digest.removeprefix("sha256:")
        head_file.chmod(0o600)
        head_file.write_bytes(b"corrupted-head-bytes")
        svc_bad_head = make_service(
            BackendSpec("postgresql", dst_dsn, cat_schema), store_bad_head, cat_world.epoch0_loc.content_digest,
        )
        with pytest.raises(ClosedValidationError, match="SHA-256 mismatch"):
            verify_catalog_post_restore(
                svc_bad_head, expected_head_digest=head_digest, expected_head_epoch=1, published_cut_ids=("cut:r06",),
            )


def test_r07_two_independent_pg18_instances_exit_drill_with_measured_rto(tmp_path: Path) -> None:
    run_exit_drill(tmp_path)


def run_exit_drill(tmp_path: Path):
    source_base = _require_dsn(DSN_ENV)
    target_base = _require_dsn(TARGET_DSN_ENV)
    _require_pg18_clis()
    psycopg = _require_pg_module()

    src_sys = read_pg_system_identifier(lambda: _autocommit_connect(psycopg, source_base))
    dst_sys = read_pg_system_identifier(lambda: _autocommit_connect(psycopg, target_base))
    assert src_sys != dst_sys, "R-07 exit drill requires two distinct PostgreSQL 18 clusters"

    with _disposable_database(source_base) as src_dsn, _disposable_database(target_base) as dst_dsn:
        _ensure_d4_roles(psycopg, dst_dsn)
        seeded = _seed_all_three_runtimes(src_dsn, tmp_path)
        src_invs = _inventories_for_db(psycopg, src_dsn, seeded)

        t0 = time.monotonic()
        _run_pg_dump_and_restore(source_dsn=src_dsn, target_dsn=dst_dsn, schema="smart_ads_d4", preserve_ownership=True)
        _run_pg_dump_and_restore(source_dsn=src_dsn, target_dsn=dst_dsn, schema=seeded.cat_schema, preserve_ownership=False)
        _run_pg_dump_and_restore(source_dsn=src_dsn, target_dsn=dst_dsn, schema=seeded.prov_schema, preserve_ownership=False)
        dst_invs = _inventories_for_db(psycopg, dst_dsn, seeded)
        d4_ok, cat_ok, prov_ok = _verify_restored_invariants(
            psycopg, dst_dsn, seeded, seeded.cat_store_root, probe_mutations=False,
        )
        rto_ms = max(1, int((time.monotonic() - t0) * 1000))

        report = build_restore_drill_report(
            drill_id="R-07",
            source_system_id=src_sys,
            target_system_id=dst_sys,
            rto_ms=rto_ms,
            source_inventories=src_invs,
            target_inventories=dst_invs,
            d4_verified=d4_ok,
            catalog_verified=cat_ok,
            provider_verified=prov_ok,
        )
        encoded = report.canonical_json()
        assert report.rto_ms >= 1
        assert b"user=" not in encoded and b"host=" not in encoded
        _verify_restored_invariants(psycopg, dst_dsn, seeded, seeded.cat_store_root, probe_mutations=True)
        return report
