"""Fixtures: one durable environment per backend (SQLite always, PostgreSQL when provided)."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from smart_ads.adapters.storage import StdlibParquetLandingCodec
from tests.catalog_runtime._support import (
    BackendSpec, build_ledger, genesis_cut_args, make_service, new_fs_world, postgres_schema,
)
from tools.catalog_runtime import DurableCatalogTransactionService


@dataclass
class DurableEnv:
    """A world on a shared filesystem object store plus a ledger on the selected backend."""

    spec: BackendSpec
    store_root: Path
    world: Any
    gen_loc: Any

    @property
    def initial_digest(self) -> str:
        return self.world.epoch0_loc.content_digest

    @property
    def codec(self) -> StdlibParquetLandingCodec:
        return StdlibParquetLandingCodec()

    def service(
        self, *, fault_point: str | None = None, hook: Callable[[str], None] | None = None,
    ) -> DurableCatalogTransactionService:
        return make_service(self.spec, self.store_root, self.initial_digest, fault_point=fault_point, hook=hook)

    def genesis_args(self, tag: str) -> dict[str, Any]:
        return genesis_cut_args(self.world, tag, self.gen_loc)


@pytest.fixture(params=["sqlite", "postgresql"])
def backend_spec(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[BackendSpec]:
    if request.param == "sqlite":
        spec = BackendSpec("sqlite", str(tmp_path / "ledger.sqlite3"))
        build_ledger(spec).install_schema()
        yield spec
        return
    with postgres_schema() as spec:
        build_ledger(spec).install_schema()
        yield spec


@pytest.fixture
def env(backend_spec: BackendSpec, tmp_path: Path) -> DurableEnv:
    root = tmp_path / "cas"
    world = new_fs_world(root)
    _, gen_loc = world.build_genesis_generation(tag="first-cut")
    world._first_gen_loc = gen_loc  # noqa: SLF001 - CurationWorld helper contract
    durable = DurableEnv(backend_spec, root, world, gen_loc)
    durable.service().install_genesis()
    return durable
