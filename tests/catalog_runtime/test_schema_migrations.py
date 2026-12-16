"""Versioned SQL catalog migrations and ADR-0002 R-02 schema parity (empty-vs-migrated)."""
from __future__ import annotations

import ast
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
import re
from typing import Any

import pytest

from smart_ads.contracts.jcs import canonicalize_jcs
from tests.catalog_runtime._support import (
    BackendSpec, build_ledger, make_service, new_fs_world, postgres_schema,
)
from tools.catalog_runtime import ledger as ledger_mod
from tools.catalog_runtime.ledger import (
    META_SQL_FILE, MIGRATION_SQL_FILES, SCHEMA_VERSION, SQL_DIR, LedgerError, LedgerNotInstalled,
    _split_sql_statements, read_migration_sql,
)

_PACKAGE_DIR = Path(ledger_mod.__file__).resolve().parent
_VENDOR_WORDS = re.compile(r"\b(neon|supabase|pg_cron)\b|fly\.io", re.IGNORECASE)


def _norm_ws(text: str | None) -> str | None:
    if text is None:
        return None
    return " ".join(text.split())


def _apply_sql_files(spec: BackendSpec, filenames: tuple[str, ...]) -> None:
    combined = "\n".join(read_migration_sql(filename) for filename in filenames)
    conn = build_ledger(spec).raw_connection()
    try:
        if spec.kind == "sqlite":
            conn.executescript("BEGIN IMMEDIATE;\n" + combined + "\nCOMMIT;")
            return
        with conn.cursor() as cur:
            cur.execute("BEGIN")
            try:
                cur.execute(combined)
                cur.execute("COMMIT")
            except BaseException:
                cur.execute("ROLLBACK")
                raise
    finally:
        conn.close()


def _introspect_sqlite(spec: BackendSpec) -> dict[str, Any]:
    conn = build_ledger(spec).raw_connection()
    try:
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        ]
        table_ddl = {
            r[0]: _norm_ws(r[1])
            for r in conn.execute(
                "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        }
        columns = {
            tbl: [(r[0], r[1], r[2].upper(), r[3], r[4], r[5]) for r in conn.execute(f"PRAGMA table_info({tbl})")]
            for tbl in tables
        }
        foreign_keys = {
            tbl: sorted((r[2], r[3], r[4], r[5], r[6], r[7]) for r in conn.execute(f"PRAGMA foreign_key_list({tbl})"))
            for tbl in tables
        }
        explicit_idx_sql = {
            r[0]: _norm_ws(r[1])
            for r in conn.execute(
                "SELECT name, sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL ORDER BY name"
            ).fetchall()
        }
        indexes = {}
        for tbl in tables:
            idx_rows = []
            for r in conn.execute(f"PRAGMA index_list({tbl})").fetchall():
                idx_name, unique, origin, partial = r[1], r[2], r[3], r[4]
                cols = tuple(c[2] for c in sorted(conn.execute(f"PRAGMA index_info({idx_name})").fetchall()))
                idx_rows.append((unique, origin, partial, cols, explicit_idx_sql.get(idx_name)))
            indexes[tbl] = sorted(idx_rows)
        meta = conn.execute("SELECT meta_key, meta_value FROM catalog_schema_meta ORDER BY meta_key").fetchall()
    finally:
        conn.close()
    return {
        "tables": tables,
        "table_ddl": table_ddl,
        "columns": columns,
        "foreign_keys": foreign_keys,
        "indexes": indexes,
        "meta": [tuple(r) for r in meta],
    }


def _strip_schema(text: str | None, schema: str) -> str | None:
    if text is None:
        return None
    return _norm_ws(text.replace(f'"{schema}".', "").replace(f"{schema}.", ""))


def _introspect_pg(spec: BackendSpec) -> dict[str, Any]:
    conn = build_ledger(spec).raw_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' ORDER BY table_name"
            )
            tables = [r[0] for r in cur.fetchall()]
            cur.execute(
                "SELECT table_name, ordinal_position, column_name, data_type, udt_name, is_nullable, column_default "
                "FROM information_schema.columns WHERE table_schema = current_schema() "
                "ORDER BY table_name, ordinal_position"
            )
            columns = [tuple(r) for r in cur.fetchall()]
            cur.execute(
                "SELECT cls.relname, con.contype::text, con.conname, pg_get_constraintdef(con.oid, true) "
                "FROM pg_catalog.pg_constraint con "
                "JOIN pg_catalog.pg_class cls ON cls.oid = con.conrelid "
                "JOIN pg_catalog.pg_namespace ns ON ns.oid = cls.relnamespace "
                "WHERE ns.nspname = current_schema() AND con.contype IN ('p', 'u', 'f', 'c', 'n') "
                "ORDER BY cls.relname, con.contype, con.conname"
            )
            constraints = [(r[0], r[1], r[2], _strip_schema(r[3], spec.schema)) for r in cur.fetchall()]
            cur.execute(
                "SELECT tbl.relname, idx_cls.relname, idx.indisunique, idx.indisprimary, "
                "pg_get_expr(idx.indpred, idx.indrelid, true), pg_get_indexdef(idx.indexrelid) "
                "FROM pg_catalog.pg_index idx "
                "JOIN pg_catalog.pg_class tbl ON tbl.oid = idx.indrelid "
                "JOIN pg_catalog.pg_class idx_cls ON idx_cls.oid = idx.indexrelid "
                "JOIN pg_catalog.pg_namespace ns ON ns.oid = tbl.relnamespace "
                "WHERE ns.nspname = current_schema() "
                "ORDER BY tbl.relname, idx_cls.relname"
            )
            indexes = [
                (r[0], r[1], r[2], r[3], _strip_schema(r[4], spec.schema), _strip_schema(r[5], spec.schema))
                for r in cur.fetchall()
            ]
            cur.execute("SELECT meta_key, meta_value FROM catalog_schema_meta ORDER BY meta_key")
            meta = [tuple(r) for r in cur.fetchall()]
    finally:
        conn.close()
    return {
        "tables": tables,
        "columns": columns,
        "constraints": constraints,
        "indexes": indexes,
        "meta": meta,
    }


@contextmanager
def _three_specs(kind: str, tmp_path: Path) -> Iterator[tuple[BackendSpec, BackendSpec, BackendSpec]]:
    if kind == "sqlite":
        yield (
            BackendSpec("sqlite", str(tmp_path / "sql_only.sqlite3")),
            BackendSpec("sqlite", str(tmp_path / "fresh_install.sqlite3")),
            BackendSpec("sqlite", str(tmp_path / "migrated.sqlite3")),
        )
        return
    with ExitStack() as stack:
        a = stack.enter_context(postgres_schema())
        b = stack.enter_context(postgres_schema())
        c = stack.enter_context(postgres_schema())
        yield (a, b, c)


def test_sql_migration_directory_matches_declared_files() -> None:
    on_disk = {p.name for p in SQL_DIR.iterdir() if p.is_file()}
    declared = {META_SQL_FILE, *(fname for _, fname in MIGRATION_SQL_FILES)}
    assert on_disk == declared
    assert MIGRATION_SQL_FILES[-1][0] == SCHEMA_VERSION


def test_sql_migrations_are_plain_portable_sql() -> None:
    for filename in (META_SQL_FILE, *(fname for _, fname in MIGRATION_SQL_FILES)):
        raw = read_migration_sql(filename)
        assert "CREATE EXTENSION" not in raw.upper()
        assert "?" not in raw and "%" not in raw
        assert _VENDOR_WORDS.search(raw) is None
        assert raw.rstrip().endswith(";")
        assert len(_split_sql_statements(raw)) >= 1
    with pytest.raises(LedgerError, match="unknown migration SQL file"):
        read_migration_sql("999_unknown.sql")


def test_ledger_module_contains_no_inline_ddl_and_respects_runtime_hygiene() -> None:
    ledger_src = Path(ledger_mod.__file__).read_text(encoding="utf-8")
    upper = ledger_src.upper()
    assert "CREATE TABLE" not in upper and "CREATE UNIQUE INDEX" not in upper
    for py_path in sorted(_PACKAGE_DIR.glob("*.py")):
        src = py_path.read_text(encoding="utf-8")
        tree = ast.parse(src)
        doc = ast.get_docstring(tree) or ""
        if py_path.name != "__init__.py":
            assert "NON-PRODUCTION" in doc, py_path.name
        assert len(src.splitlines()) <= 800, py_path.name
        for node in ast.walk(tree):
            assert not isinstance(node, ast.Assert), py_path.name
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                assert (node.end_lineno - node.lineno + 1) <= 49, f"{py_path.name}:{node.name}"


def test_split_sql_statements_handles_comments_quotes_and_rejects_malformed() -> None:
    parsed = _split_sql_statements(
        "-- leading comment\n"
        "INSERT INTO t (k, v) VALUES ('a;b', 'it''s'); -- inline\n"
        "SELECT 1;\n"
        "-- trailing comment without newline"
    )
    assert parsed == ("INSERT INTO t (k, v) VALUES ('a;b', 'it''s')", "SELECT 1")

    for bad in (
        "",
        "   \n-- only comment",
        "SELECT 1",
        "SELECT 'unclosed;",
        "/* block comment */ SELECT 1;",
        "SELECT 1; */",
        'SELECT "id" FROM t;',
    ):
        with pytest.raises(LedgerError, match=r"migration SQL|unsupported SQL"):
            _split_sql_statements(bad)


def _assert_expected_objects(snap: dict[str, Any], backend_kind: str) -> None:
    assert snap["tables"] == [
        "catalog_cell",
        "catalog_cut",
        "catalog_genesis_consumption",
        "catalog_schema_meta",
        "catalog_snapshot_publication",
    ]
    assert snap["meta"] == [("schema_version", "3")]
    if backend_kind == "sqlite":
        sqls = [sql for _, _, partial, _, sql in snap["indexes"]["catalog_cut"] if partial and sql]
        assert any("catalog_cut_one_open_intent" in s for s in sqls)
        assert any("catalog_cut_one_per_epoch" in s for s in sqls)
        return
    partial_names = {
        r[1] for r in snap["indexes"] if r[0] == "catalog_cut" and r[2] and r[4] is not None
    }
    assert {"catalog_cut_one_open_intent", "catalog_cut_one_per_epoch"} <= partial_names


def _commit_v1_cut(spec: BackendSpec, store_root: Path, tag: str) -> Any:
    world = new_fs_world(store_root)
    _, gen_loc = world.build_genesis_generation(tag=tag)
    svc = make_service(spec, store_root, world.epoch0_loc.content_digest)
    svc.install_genesis()
    svc.commit_partition_cut(
        cut_id=f"cut:{tag}",
        cas_linearization_id=f"lin:{tag}",
        committed_at_utc="2026-12-14T00:00:00Z",
        expected_old_catalog_locator=world.epoch0_loc,
        expected_old_catalog_epoch=0,
        generation_manifest_locator=gen_loc,
        new_catalog_id=f"catalog:{tag}",
        genesis_record_locator=world.genesis_loc,
    )
    return svc


def _verify_and_publish(svc: Any, tag: str) -> None:
    assert svc.verify_ledger() == 1
    snap, snap_loc = svc.publish_dataset_snapshot(
        cut_id=f"cut:{tag}", snapshot_id=f"snapshot:{tag}", created_at="2026-12-14T00:01:00Z",
    )
    assert canonicalize_jcs(snap.to_dict())
    assert svc.observe_publication(cut_id=f"cut:{tag}").snapshot_locator == snap_loc
    assert svc.reconcile().status == "clean"


_ALL_FILES = (META_SQL_FILE, *(filename for _, filename in MIGRATION_SQL_FILES))


@pytest.mark.parametrize("installed", ["1", "2"])
@pytest.mark.parametrize("backend_kind", ["sqlite", "postgresql"])
def test_sql_only_fresh_install_and_upgrade_from_each_version_produce_identical_schema(
    backend_kind: str, installed: str, tmp_path: Path,
) -> None:
    with _three_specs(backend_kind, tmp_path) as (spec_sql, spec_fresh, spec_mig):
        _apply_sql_files(spec_sql, _ALL_FILES)
        build_ledger(spec_fresh).install_schema()

        _apply_sql_files(spec_mig, _ALL_FILES[: int(installed) + 1])
        mig_ledger = build_ledger(spec_mig)
        assert not mig_ledger.schema_installed()
        with mig_ledger.transaction(write=False) as tx:
            assert tx.schema_version() == installed
        svc_mig = _commit_v1_cut(spec_mig, tmp_path / f"store_mig_{backend_kind}", "r02-mig")
        for _ in range(2):  # installing again is a no-op
            mig_ledger.install_schema()
            assert mig_ledger.schema_installed()

        introspect = _introspect_sqlite if backend_kind == "sqlite" else _introspect_pg
        snap_sql = introspect(spec_sql)
        snap_fresh = introspect(spec_fresh)
        snap_mig = introspect(spec_mig)
        _assert_expected_objects(snap_sql, backend_kind)
        assert snap_sql == snap_fresh == snap_mig

        _verify_and_publish(svc_mig, "r02-mig")

        assert build_ledger(spec_sql).schema_installed()
        svc_sql = _commit_v1_cut(spec_sql, tmp_path / f"store_sql_{backend_kind}", "r02-sql")
        _verify_and_publish(svc_sql, "r02-sql")


@contextmanager
def _one_spec(kind: str, tmp_path: Path) -> Iterator[BackendSpec]:
    if kind == "sqlite":
        yield BackendSpec("sqlite", str(tmp_path / "v2.sqlite3"))
        return
    with postgres_schema() as spec:
        yield spec


@pytest.mark.parametrize("backend_kind", ["sqlite", "postgresql"])
def test_v2_publication_is_preserved_unconfirmed_until_its_object_is_verified(backend_kind: str, tmp_path: Path) -> None:
    with _one_spec(backend_kind, tmp_path) as spec:
        ledger = build_ledger(spec)
        ledger.install_schema()
        svc = _commit_v1_cut(spec, tmp_path / "store", "v2")
        _verify_and_publish(svc, "v2")
        pinned = ledger.find_publication("cut:v2")
        conn = ledger.raw_connection()
        try:  # back to the exact v2 layout, holding one publication
            for statement in (
                "DROP TABLE catalog_snapshot_publication",
                *_split_sql_statements(read_migration_sql("002_snapshot_publication.sql")),
            ):
                conn.cursor().execute(statement)
            conn.cursor().execute(
                ledger.dialect.sql("INSERT INTO catalog_snapshot_publication VALUES (?, ?, ?)"),
                ("cut:v2", pinned.snapshot_json, pinned.object_digest),
            )
        finally:
            conn.close()
        assert not ledger.schema_installed()
        ledger.install_schema()

        def confirmed() -> list[tuple[Any, ...]]:
            with ledger.transaction(write=False) as tx:
                return tx.query("SELECT cut_id, object_confirmed FROM catalog_snapshot_publication")

        assert ledger.find_publication("cut:v2") == pinned and confirmed() == [("cut:v2", 0)]
        svc.resume_dataset_snapshot(cut_id="cut:v2")
        assert confirmed() == [("cut:v2", 1)]
        with pytest.raises(Exception, match="(?i)check"):
            with ledger.transaction(write=True) as tx:
                tx.execute("UPDATE catalog_snapshot_publication SET object_confirmed = 2")


@pytest.mark.parametrize("backend_kind", ["sqlite", "postgresql"])
def test_v2_without_its_publication_table_is_not_rebuilt_and_unknown_versions_are_refused(
    backend_kind: str, tmp_path: Path,
) -> None:
    with _one_spec(backend_kind, tmp_path) as spec:
        _apply_sql_files(spec, _ALL_FILES[:3])
        ledger = build_ledger(spec)
        conn = ledger.raw_connection()
        try:
            conn.cursor().execute("DROP TABLE catalog_snapshot_publication")
            with pytest.raises(LedgerNotInstalled, match="003_snapshot_confirmation.sql to v2 catalog"):
                ledger.install_schema()
            conn.cursor().execute("UPDATE catalog_schema_meta SET meta_value = '4'")
            with pytest.raises(LedgerError, match="unsupported schema_version"):
                ledger.install_schema()
        finally:
            conn.close()
