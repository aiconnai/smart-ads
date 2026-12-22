"""NON-PRODUCTION PostgreSQL 18 side of the joint backup, effect_authorized: false.

Dumps and restores the whole database with ``pg_dump``/``pg_restore``, fingerprints every user schema and reads
the ceremony through ``PostgresFence``. The password goes to the tools through ``PGPASSWORD``, never argv.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Final

from smart_ads.contracts.jcs import canonicalize_jcs
from tools.readiness_ops.postgres_fence import PostgresFence
from tools.runtime_host.joint_backup import JointBackupError
from tools.runtime_host.pg_direct import _validated_settings

_NAME: Final[re.Pattern[str]] = re.compile(r"[a-z_][a-z0-9_]{0,62}")
_LIBPQ_ENV: Final[re.Pattern[str]] = re.compile(r"PG[A-Z]+")
_USER: Final[str] = "n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'"
_SESSION: Final[tuple[str, ...]] = (
    "SET LOCAL TimeZone = 'UTC'", "SET LOCAL DateStyle = 'ISO, YMD'", "SET LOCAL IntervalStyle = 'postgres'",
    "SET LOCAL extra_float_digits = 1", "SET LOCAL bytea_output = 'hex'",
)
_IN_SCHEMA: Final[str] = "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = %s"
_CATALOG: Final[dict[str, str]] = {
    "relations": "SELECT c.relname::text, c.relkind::text, c.relpersistence::text, i.indisunique::text, "
                 "i.indisvalid::text FROM pg_catalog.pg_class c LEFT JOIN pg_catalog.pg_index i "
                 f"ON i.indexrelid = c.oid {_IN_SCHEMA} ORDER BY 1",
    "columns": "SELECT c.relname::text, a.attname::text, pg_catalog.format_type(a.atttypid, a.atttypmod), "
               "a.attnotnull::text FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid "
               f"{_IN_SCHEMA} AND a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r', 'p', 'v', 'm') "
               "ORDER BY c.relname, a.attnum",
    "triggers": "SELECT c.relname::text, t.tgname::text, t.tgenabled::text, t.tgtype::text, p.proname::text, "
                "pg_catalog.encode(t.tgargs, 'hex') FROM pg_catalog.pg_trigger t "
                "JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid "
                f"{_IN_SCHEMA} AND NOT t.tgisinternal ORDER BY 1, 2",
    "constraints": "SELECT c.relname::text, k.conname::text, k.contype::text, k.convalidated::text "
                   "FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid = k.conrelid "
                   f"{_IN_SCHEMA} AND k.contype <> 'n' ORDER BY 1, 2",
    "functions": "SELECT p.proname::text, pg_catalog.pg_get_function_identity_arguments(p.oid), p.prosrc, "
                 "p.proconfig::text, p.prosecdef::text FROM pg_catalog.pg_proc p "
                 "JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = %s ORDER BY 1, 2",
}
_OCCUPIED: Final[str] = (
    "SELECT (SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
    f"WHERE {_USER}) + (SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n "
    f"ON n.oid = p.pronamespace WHERE {_USER}) + (SELECT count(*) FROM pg_catalog.pg_type t "
    f"JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace WHERE {_USER}) + (SELECT count(*) "
    f"FROM pg_catalog.pg_namespace n WHERE {_USER} AND n.nspname <> 'public') + "
    "(SELECT count(*) FROM pg_catalog.pg_largeobject_metadata) + "
    "(SELECT count(*) FROM pg_catalog.pg_extension WHERE extname <> 'plpgsql')"
)


@dataclass(frozen=True, slots=True)
class Layout:
    """Schemas the ceremony depends on. The dump always covers the whole database."""

    ledger_schemas: tuple[str, ...]
    head_schema: str
    fence_schema: str

    def tables(self) -> set[tuple[str, str]]:
        names = (*self.ledger_schemas, self.head_schema, self.fence_schema)
        if not self.ledger_schemas or any(type(n) is not str or _NAME.fullmatch(n) is None for n in names):
            raise JointBackupError("joint_backup: invalid schema layout")
        required = {(self.head_schema, "live_certification_head"),
                    (self.head_schema, "live_certification_head_history"),
                    (self.fence_schema, "ceremony_writer_fence"), (self.fence_schema, "ceremony_writer_effect")}
        return required | {(s, t) for s in self.ledger_schemas for t in ("reservation", "consumption")}


def _rows(cur: Any, sql: str, params: tuple[Any, ...] | None = None) -> list[list[Any]]:
    cur.execute(sql, params)
    return [list(row) for row in cur.fetchall()]


def _ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _row_digest(cur: Any, schema: str, table: str) -> list[str]:
    cur.execute(f'SELECT ROW(_r.*)::text COLLATE "C" FROM ONLY {_ident(schema)}.{_ident(table)} AS _r '  # noqa: S608
                "ORDER BY 1")
    digest, count = hashlib.sha256(), 0
    while batch := cur.fetchmany(500):
        for (text,) in batch:
            raw = text.encode("utf-8")
            digest.update(len(raw).to_bytes(8, "big") + raw)
            count += 1
    return [str(count), digest.hexdigest()]


def _schema_digest(cur: Any, schema: str) -> str:
    parts: dict[str, Any] = {name: _rows(cur, sql, (schema,)) for name, sql in _CATALOG.items()}
    parts["rows"], parts["sequences"] = {}, {}
    for name, kind, *_ in parts["relations"]:
        if kind == "r":
            parts["rows"][name] = _row_digest(cur, schema, name)
        elif kind == "S":
            parts["sequences"][name] = _rows(
                cur, f"SELECT last_value::text, is_called::text FROM {_ident(schema)}.{_ident(name)}")  # noqa: S608
    return "sha256:" + hashlib.sha256(canonicalize_jcs(parts)).hexdigest()


def _conninfo(settings: Mapping[str, Any]) -> str:
    parts = []
    for key, value in settings.items():
        if key not in {"password", "options"} and value != "":
            escaped = str(value).replace("\\", "\\\\").replace("'", "\\'")
            parts.append(f"{key}='{escaped}'")
    return " ".join(parts)


class Postgres18Database:
    """``SnapshotDatabase`` over one direct PostgreSQL 18 database. Tool paths must be absolute."""

    def __init__(self, *, dsn: str, layout: Layout, connect: Callable[..., Any], pg_dump: str, pg_restore: str,
                 base_env: Mapping[str, str] | None = None, run: Callable[..., Any] = subprocess.run,
                 timeout_seconds: int = 900, allow_insecure_loopback_for_tests: bool = False) -> None:
        paths_ok = all(type(p) is str and os.path.isabs(p) for p in (pg_dump, pg_restore))
        if (not paths_ok or type(layout) is not Layout or not callable(connect) or not callable(run)
                or type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 3600):
            raise JointBackupError("joint_backup: invalid database configuration")
        self._required = layout.tables()
        settings = _validated_settings(dsn, allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests)
        settings["target_session_attrs"] = "primary"
        self._settings, self._layout, self._connect, self._run = settings, layout, connect, run
        self._pg_dump, self._pg_restore, self._timeout = pg_dump, pg_restore, timeout_seconds
        self._env = {k: v for k, v in (base_env or {}).items() if _LIBPQ_ENV.fullmatch(k) is None}
        self._env["LC_ALL"] = "C"
        if "password" in settings:
            self._env["PGPASSWORD"] = str(settings["password"])

    def _connection(self, schema: str) -> Any:
        if "PGSERVICE" in os.environ:
            raise JointBackupError("joint_backup: ambient service configuration forbidden")
        options = f"{self._settings['options']} -c search_path={schema}"
        return self._connect(autocommit=True, **{**self._settings, "options": options})

    @contextmanager
    def _read(self) -> Iterator[Any]:
        conn = self._connection("pg_catalog")
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ ONLY ISOLATION LEVEL REPEATABLE READ")
                for setting in _SESSION:
                    cur.execute(setting)
                yield cur
                cur.execute("COMMIT")
        finally:
            conn.close()

    def _require_layout(self, cur: Any) -> None:
        found = _rows(cur, "SELECT n.nspname::text, c.relname::text FROM pg_catalog.pg_class c "
                           f"JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = 'r' AND {_USER}")
        if not self._required <= {tuple(row) for row in found}:
            raise JointBackupError("joint_backup: ledger, head or fence tables are missing")

    def identity(self) -> dict[str, str]:
        with self._read() as cur:
            (system_id, database), = _rows(
                cur, "SELECT system_identifier::text, pg_catalog.current_database() FROM pg_catalog.pg_control_system()")
        return {"system_id": system_id, "database": database}

    def require_empty(self) -> None:
        with self._read() as cur:
            if _rows(cur, _OCCUPIED) != [[0]]:
                raise JointBackupError("joint_backup: destination database is not empty")

    def inventory(self) -> dict[str, str]:
        with self._read() as cur:
            self._require_layout(cur)
            schemas = _rows(cur, f"SELECT n.nspname::text FROM pg_catalog.pg_namespace n WHERE {_USER} ORDER BY 1")
            return {name: _schema_digest(cur, name) for name, in schemas}

    def _fence(self) -> PostgresFence:
        return PostgresFence(lambda: self._connection(self._layout.fence_schema))

    def ceremony(self, ceremony_digest: str) -> dict[str, Any]:
        with self._read() as cur:
            self._require_layout(cur)  # Without both tables install_schema would create instead of verify.
        fence = self._fence()
        fence.install_schema()
        status = fence.status(ceremony_digest)
        head, floor = status.checkpoint, status.time_floor
        return {"ceremony_digest": status.ceremony_digest, "release_digest": head["release_digest"],
                "head_digest": status.head_digest, "head_sequence": head["sequence"],
                "generation": status.generation, "lease_state": status.lease_state,
                "time_floor": {"generation": floor.generation, "instant_us": floor.instant_us,
                               "lower_us": floor.lower_us},
                "snapshot": head["snapshot"], "members": head["members"]}

    def quarantine(self, ceremony_digest: str, generation: int) -> None:
        self._fence().revoke(ceremony_digest, expected_generation=generation)

    def _transfer(self, tool: str, name: str, flags: list[str], **streams: Any) -> None:
        try:
            version = self._run([tool, "--version"], env=self._env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=15, check=True)
            if re.match(rb"^" + name.encode() + rb" \(PostgreSQL\) 18(?:\.|\s|$)", version.stdout) is None:
                raise ValueError
            self._run([tool, *flags, "--no-owner", "--no-privileges", "--no-password",
                       f"--dbname={_conninfo(self._settings)}"],
                      env=self._env, stderr=subprocess.DEVNULL, timeout=self._timeout, check=True, **streams)
            return
        except Exception:
            pass
        raise JointBackupError("joint_backup: database transfer tool failed")

    def dump(self, output: Path) -> None:
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            self._transfer(self._pg_dump, "pg_dump", ["--format=custom"], stdin=subprocess.DEVNULL, stdout=stream)
        with output.open("rb") as stream:
            if stream.read(5) != b"PGDMP":
                raise JointBackupError("joint_backup: database transfer tool failed")

    def restore(self, archive: Path) -> None:
        with archive.open("rb") as stream:
            self._transfer(self._pg_restore, "pg_restore",
                           ["--format=custom", "--single-transaction", "--exit-on-error"],
                           stdin=stream, stdout=subprocess.DEVNULL)
