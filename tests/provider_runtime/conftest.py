"""Fixtures: one durable backend spec per backend (SQLite always, PG 18 when provided)."""
from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.provider_runtime._support import ProviderBackendSpec, postgres_provider_schema
from tools.provider_runtime import ReservationLedger


@pytest.fixture(params=["sqlite", "postgresql"])
def backend_spec(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[ProviderBackendSpec]:
    if request.param == "sqlite":
        db_path = tmp_path / "provider.sqlite3"
        ReservationLedger(db_path)
        yield ProviderBackendSpec("sqlite", str(db_path))
        return
    with postgres_provider_schema() as spec:
        yield spec
