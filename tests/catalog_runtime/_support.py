"""Shared helpers: backend specs, durable worlds built from the existing CurationWorld fixture, fault hooks.

Backends: a SQLite WAL file in ``tmp_path`` always runs.  PostgreSQL runs only when the integrator supplies a
disposable server via ``SMART_ADS_TEST_POSTGRES_DSN`` (read by THIS test module only, never by production
code); ``SMART_ADS_REQUIRE_POSTGRES=1`` turns a missing server or driver into a failure instead of a skip.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
from typing import Any
import uuid

import pytest

from smart_ads.adapters.storage import FilesystemCellObjectStore, StdlibParquetLandingCodec
from smart_ads.application.curation_pipeline import publish_dataset_snapshot
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.domain.catalog import (
    DatasetCatalog, DatasetCatalogCutReceipt, DatasetCatalogGenesisRecord, GenerationManifest,
)
from tools.catalog_runtime import (
    POSTGRESQL_DIALECT, SQLITE_DIALECT, CatalogLedger, DurableCatalogTransactionService, sqlite_connection_factory,
)

DSN_ENV = "SMART_ADS_TEST_POSTGRES_DSN"
REQUIRE_ENV = "SMART_ADS_REQUIRE_POSTGRES"
CRASH_EXIT_CODE = 17


@dataclass(frozen=True)
class BackendSpec:
    """Picklable description of one ledger backend (rebuilt inside spawned processes)."""

    kind: str
    target: str
    schema: str = ""


def _pg_connect(spec: BackendSpec) -> Any:
    import psycopg  # noqa: PLC0415 - optional driver, only present on the integrator's test host

    return psycopg.connect(spec.target, autocommit=True, options=f"-c search_path={spec.schema}")


def build_ledger(spec: BackendSpec) -> CatalogLedger:
    if spec.kind == "sqlite":
        return CatalogLedger(sqlite_connection_factory(spec.target), SQLITE_DIALECT)
    return CatalogLedger(lambda: _pg_connect(spec), POSTGRESQL_DIALECT)


def exec_raw(spec: BackendSpec, sql: str, params: tuple[Any, ...] = ()) -> None:
    """Run one statement on a separate autocommit connection (operator-style tampering)."""
    ledger = build_ledger(spec)
    conn = ledger.raw_connection()
    try:
        cur = conn.cursor()
        cur.execute(ledger.dialect.sql(sql), params)
        cur.close()
    finally:
        conn.close()


def _require_or_skip(reason: str) -> None:
    if os.environ.get(REQUIRE_ENV) == "1":
        pytest.fail(reason)
    pytest.skip(reason)


@contextmanager
def postgres_schema() -> Iterator[BackendSpec]:
    """Create an isolated schema on the integrator's disposable PostgreSQL 18 server and drop it afterwards."""
    dsn = os.environ.get(DSN_ENV)
    if not dsn:
        _require_or_skip(f"{DSN_ENV} not set: no disposable PostgreSQL provided")
    try:
        import psycopg  # noqa: PLC0415
    except ImportError:
        _require_or_skip("psycopg is not installed on this host")
    name = f"catalog_test_{uuid.uuid4().hex}"
    with psycopg.connect(dsn, autocommit=True) as admin:
        major = int(admin.execute("SHOW server_version_num").fetchone()[0]) // 10000
        if major != 18:
            pytest.fail(f"expected the disposable PostgreSQL 18, server major version is {major}")
        admin.execute(f"CREATE SCHEMA {name}")
        try:
            yield BackendSpec("postgresql", dsn, name)
        finally:
            admin.execute(f"DROP SCHEMA {name} CASCADE")


def new_fs_world(store_root: Path) -> Any:
    """Build the existing ``CurationWorld`` fixture over a durable ``FilesystemCellObjectStore``."""
    import tests.unit.test_curation_and_catalog as base  # noqa: PLC0415

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(base, "InMemoryCellObjectStore", lambda: FilesystemCellObjectStore(store_root))
        return base.CurationWorld()


def new_memory_world() -> Any:
    import tests.unit.test_curation_and_catalog as base  # noqa: PLC0415

    return base.CurationWorld()


def make_service(
    spec: BackendSpec, store_root: Path | str, initial_digest: str, *, fault_point: str | None = None,
    hook: Callable[[str], None] | None = None,
) -> DurableCatalogTransactionService:
    """Open a service exactly as a fresh process would: new ledger, new store handle, new codec."""
    return DurableCatalogTransactionService(
        build_ledger(spec), FilesystemCellObjectStore(store_root),
        ArtifactLocator.from_digest(DatasetCatalog.SCHEMA, initial_digest),
        parquet_codec=StdlibParquetLandingCodec(), fault_hook=hook or crash_hook(fault_point),
    )


def crash_hook(fault_point: str | None) -> Callable[[str], None]:
    """Hook that kills the process (no cleanup, no finally) when ``fault_point`` is reached."""

    def hook(point: str) -> None:
        if fault_point is not None and point == fault_point:
            os._exit(CRASH_EXIT_CODE)

    return hook


def genesis_cut_args(world: Any, tag: str, gen_loc: ArtifactLocator | None = None) -> dict[str, Any]:
    """Primitive (picklable) arguments of an epoch-0 genesis cut."""
    gen = gen_loc or world._first_gen_loc  # noqa: SLF001 - fixture contract
    return {
        "cut_id": f"cut:{tag}", "cas_linearization_id": f"lin:{tag}", "committed_at_utc": "2026-11-11T03:07:00Z",
        "expected_old_digest": world.epoch0_loc.content_digest, "expected_old_epoch": 0,
        "generation_digest": gen.content_digest, "new_catalog_id": f"catalog:{tag}",
        "genesis_digest": world.genesis_loc.content_digest,
    }


def cut_kwargs(args: dict[str, Any]) -> dict[str, Any]:
    """Rebuild ``commit_partition_cut`` keyword arguments from primitive ``args``."""
    genesis = args.get("genesis_digest")
    return {
        "cut_id": args["cut_id"], "cas_linearization_id": args["cas_linearization_id"],
        "committed_at_utc": args["committed_at_utc"],
        "expected_old_catalog_locator": ArtifactLocator.from_digest(DatasetCatalog.SCHEMA, args["expected_old_digest"]),
        "expected_old_catalog_epoch": args["expected_old_epoch"],
        "generation_manifest_locator": ArtifactLocator.from_digest(GenerationManifest.SCHEMA, args["generation_digest"]),
        "new_catalog_id": args["new_catalog_id"],
        "genesis_record_locator": None if genesis is None else ArtifactLocator.from_digest(DatasetCatalogGenesisRecord.SCHEMA, genesis),
    }


def second_generation(world: Any, cat1_loc: ArtifactLocator, cut1_loc: ArtifactLocator, tag: str = "dec-1") -> ArtifactLocator:
    """Build the epoch-1 -> epoch-2 incremental generation with the existing fixture helpers."""
    _, snap_loc = publish_dataset_snapshot(
        snapshot_id=f"snapshot:{tag}", created_at="2026-11-11T03:10:00Z", cut_receipt_locator=cut1_loc, store=world.store,
    )
    _, ev_loc, _, _ = world.store_operational_read("2026-12-01", tag=tag, obs_ref=f"observation:{tag}")
    _, _, gen_loc = world.cur_and_gen(
        tag=tag, mode="incremental", anchor="2026-12-01", days=1, ev_locs=(ev_loc,), base_cat=cat1_loc, snap=snap_loc, cut=cut1_loc,
    )
    return gen_loc


def incremental_cut_args(head_loc: ArtifactLocator, head_epoch: int, gen_loc: ArtifactLocator, tag: str) -> dict[str, Any]:
    return {
        "cut_id": f"cut:{tag}", "cas_linearization_id": f"lin:{tag}", "committed_at_utc": "2026-11-11T04:00:00Z",
        "expected_old_digest": head_loc.content_digest, "expected_old_epoch": head_epoch,
        "generation_digest": gen_loc.content_digest, "new_catalog_id": f"catalog:{tag}", "genesis_digest": None,
    }


def receipt_loc_of(digest: str) -> ArtifactLocator:
    return ArtifactLocator.from_digest(DatasetCatalogCutReceipt.SCHEMA, digest)
