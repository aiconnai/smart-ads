"""The disposable-schema fixture replaces and marks the schema atomically, or changes nothing."""
from __future__ import annotations

from typing import Any

import pytest

from tests.d4_runtime import conftest
from tools.d4_runtime import admin


class _Conn:
    """Records the transaction: `durable` is what survives, `pending` is the open transaction."""

    def __init__(self, fail_on: str | None) -> None:
        self.fail_on, self.pending, self.durable, self.commits = fail_on, [], [], 0

    def cursor(self) -> "_Conn":
        return self

    def __enter__(self) -> "_Conn":
        return self

    def __exit__(self, *_: Any) -> None:
        return None

    def close(self) -> None:
        return None

    def execute(self, sql: str, params: Any = None) -> None:
        if self.fail_on is not None and self.fail_on in sql:
            raise RuntimeError("migration failed")
        self.pending.append(sql)

    def commit(self) -> None:
        self.durable, self.pending, self.commits = self.durable + self.pending, [], self.commits + 1

    def rollback(self) -> None:
        self.pending = []


@pytest.mark.parametrize("stage5", [False, True])
def test_drop_migrations_and_marker_share_one_commit(stage5: bool) -> None:
    conn = _Conn(None)
    conftest.install_disposable_schema(conn, stage5=stage5)
    assert conn.commits == 1 and len(conn.durable) == (4 if stage5 else 3)
    assert conn.durable[0].startswith("DROP SCHEMA") and conftest.TEST_SCHEMA_COMMENT in conn.durable[-1]


@pytest.mark.parametrize("fail_on", ["CREATE SCHEMA", "cas_decomposition_head", conftest.TEST_SCHEMA_COMMENT])
def test_a_failure_at_any_step_leaves_nothing_behind(fail_on: str) -> None:
    conn = _Conn(fail_on)
    with pytest.raises(RuntimeError, match="migration failed"):
        conftest.install_disposable_schema(conn, stage5=True)
    assert (conn.commits, conn.durable, conn.pending) == (0, [], [])


@pytest.mark.postgres
def test_a_broken_migration_does_not_block_the_next_run(pg: Any, pg_dsn: str, monkeypatch: pytest.MonkeyPatch) -> None:
    read = admin.read_sql
    with monkeypatch.context() as patch:
        patch.setattr(admin, "read_sql", lambda name: read(name) + (
            "\nSELECT 1/0;" if name == admin.DECOMPOSITION_FILE else ""))
        with pytest.raises(pg.psycopg.errors.DivisionByZero):
            conftest._fresh_schema(pg_dsn, stage5=True)
    marker = "SELECT obj_description(oid, 'pg_namespace') FROM pg_namespace WHERE nspname = 'smart_ads_d4'"
    assert pg.scalar(marker) == conftest.TEST_SCHEMA_COMMENT  # the previous schema is intact and still ours
    conftest._fresh_schema(pg_dsn, stage5=True)
    assert pg.scalar(marker) == conftest.TEST_SCHEMA_COMMENT
