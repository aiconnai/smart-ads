"""Dual-backend (PostgreSQL 18 / SQLite) durable store for ``live_certification_head/v1`` (NON-PRODUCTION).

Follows the ``served_snapshot_pointer`` hygiene: an injected connection factory (autocommit connections,
explicit ``BEGIN``), redacted driver errors, PG advisory transaction lock + ``SELECT ... FOR UPDATE``
(SQLite ``BEGIN IMMEDIATE``) so the epoch CAS is linearizable, defensive triggers (see
``sql/001_live_certification_head.sql`` and the SQLite twin below), and digest-verified readback of the
row and its append-only history. This module never imports a database driver: callers inject them.

Head and history correspond one to one at COMMIT on both backends: PostgreSQL uses the deferred constraint
trigger ``live_cert_head_history_match``; SQLite has no deferred triggers, so the head row carries a
``DEFERRABLE INITIALLY DEFERRED`` foreign key to its exact history row. SQLite needs two per-connection
pragmas (``foreign_keys`` and ``recursive_triggers``); ``LiveCertHeadStore`` sets and reads back both before
every transaction, and the insert guards also refuse ``INSERT OR REPLACE`` without relying on them. A foreign
writer that turns ``foreign_keys`` off can still commit one head without its history entry: reads then fail
closed, and the CAS guard refuses to advance that head any further.

A CAS validates the proposed ``HeadAdvance`` before its first write, then reads the new head and history rows
back inside the same transaction and commits only if both decode to exactly what was proposed.
"""
from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
from typing import Any, Final

from smart_ads.contracts.jcs import MAX_JCS_SAFE_INT, ArtifactLocator, canonicalize_jcs, loads_strict_json
from smart_ads.contracts.scalars import (
    ClosedValidationError,
    validate_envelope_timestamp_utc,
    validate_opaque_ref,
    validate_sha256_prefixed,
)

ConnectionFactory = Callable[[], Any]
HEAD_SCHEMA: Final[str] = "smart_ads/live_certification_head/v1"
TRANSITION_SCHEMA: Final[str] = "smart_ads/live_certification_transition/v1"
CERTIFICATE_SCHEMA: Final[str] = "smart_ads/live_certification_certificate/v1"
PG_SQL_PATH: Final[Path] = Path(__file__).resolve().parent / "sql" / "001_live_certification_head.sql"
_IDENTITY_DOMAIN: Final[str] = "smart_ads/readiness_ops/live_certification_head_identity/v1"
_ROW_DOMAIN: Final[str] = "smart_ads/readiness_ops/live_certification_head_row/v1"
_LOCK_DOMAIN: Final[str] = "smart_ads/readiness_ops/live_certification_head_lock/v1"
_DRIVER_RE: Final[re.Pattern[str]] = re.compile(r"\A[a-z][a-z0-9_]{0,63}\Z")
_TABLES: Final[frozenset[str]] = frozenset({"live_certification_head", "live_certification_head_history"})
SQLITE_TRIGGERS: Final[frozenset[str]] = frozenset({
    "live_cert_head_insert_guard", "live_cert_head_cas_guard", "live_cert_head_no_delete",
    "live_cert_history_chain", "live_cert_history_no_update", "live_cert_history_no_delete",
})
PG_TRIGGERS: Final[frozenset[str]] = SQLITE_TRIGGERS | {
    "live_cert_head_no_truncate", "live_cert_history_no_truncate", "live_cert_head_history_match",
}
SQLITE_PRAGMAS: Final[tuple[str, ...]] = ("foreign_keys", "recursive_triggers")
_REGRESSION_MARKERS: Final[tuple[str, ...]] = ("live_cert_head_", "live_cert_history_", "foreign key constraint")
_CONFLICT_MARKERS: Final[tuple[str, ...]] = ("unique constraint", "duplicate key", "uniqueviolation")
_COLS: Final[str] = (
    "head_identity_digest, tenant_ref, binding_ref, resource_scope_ref, driver_id, canonical_query_digest, head_epoch, "
    "head_locator_json, head_digest, transition_locator_json, certificate_locator_json, certified_fingerprint_digest, "
    "published_at_utc, row_digest"
)
_HIST_COLS: Final[str] = "head_identity_digest, head_epoch, head_digest, certified_fingerprint_digest, published_at_utc, row_digest"
_SHA_CHECK = "CHECK (length({c}) = 71 AND substr({c}, 1, 7) = 'sha256:')"

SQLITE_DDL: Final[str] = f"""
CREATE TABLE live_certification_head (
    head_identity_digest TEXT PRIMARY KEY {_SHA_CHECK.format(c='head_identity_digest')},
    tenant_ref TEXT NOT NULL, binding_ref TEXT NOT NULL, resource_scope_ref TEXT NOT NULL, driver_id TEXT NOT NULL,
    canonical_query_digest TEXT NOT NULL {_SHA_CHECK.format(c='canonical_query_digest')},
    head_epoch INTEGER NOT NULL CHECK (head_epoch >= 1),
    head_locator_json TEXT NOT NULL, head_digest TEXT NOT NULL {_SHA_CHECK.format(c='head_digest')},
    transition_locator_json TEXT NOT NULL, certificate_locator_json TEXT NOT NULL,
    certified_fingerprint_digest TEXT NOT NULL {_SHA_CHECK.format(c='certified_fingerprint_digest')},
    published_at_utc TEXT NOT NULL, row_digest TEXT NOT NULL {_SHA_CHECK.format(c='row_digest')},
    FOREIGN KEY ({_HIST_COLS}) REFERENCES live_certification_head_history ({_HIST_COLS}) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE TABLE live_certification_head_history (
    head_identity_digest TEXT NOT NULL REFERENCES live_certification_head(head_identity_digest),
    head_epoch INTEGER NOT NULL CHECK (head_epoch >= 1), head_digest TEXT NOT NULL UNIQUE,
    certified_fingerprint_digest TEXT NOT NULL, published_at_utc TEXT NOT NULL, row_digest TEXT NOT NULL,
    PRIMARY KEY (head_identity_digest, head_epoch),
    UNIQUE ({_HIST_COLS})
) STRICT;
CREATE TRIGGER live_cert_head_insert_guard BEFORE INSERT ON live_certification_head FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'live_cert_head_genesis_epoch_required') WHERE NEW.head_epoch <> 1;
    SELECT RAISE(ABORT, 'live_cert_head_replace_forbidden')
    WHERE EXISTS (SELECT 1 FROM live_certification_head_history WHERE head_identity_digest = NEW.head_identity_digest)
       OR EXISTS (SELECT 1 FROM live_certification_head WHERE head_identity_digest = NEW.head_identity_digest);
END;
CREATE TRIGGER live_cert_head_cas_guard BEFORE UPDATE ON live_certification_head FOR EACH ROW
WHEN NEW.head_identity_digest IS NOT OLD.head_identity_digest OR NEW.tenant_ref IS NOT OLD.tenant_ref
   OR NEW.binding_ref IS NOT OLD.binding_ref OR NEW.resource_scope_ref IS NOT OLD.resource_scope_ref
   OR NEW.driver_id IS NOT OLD.driver_id OR NEW.canonical_query_digest IS NOT OLD.canonical_query_digest
   OR NEW.head_epoch <> OLD.head_epoch + 1 OR NEW.head_digest = OLD.head_digest
   OR NOT EXISTS (SELECT 1 FROM live_certification_head_history h
       WHERE h.head_identity_digest = OLD.head_identity_digest AND h.head_epoch = OLD.head_epoch)
BEGIN
    SELECT RAISE(ABORT, 'live_cert_head_epoch_regression_or_fork');
END;
CREATE TRIGGER live_cert_head_no_delete BEFORE DELETE ON live_certification_head FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'live_cert_head_delete_forbidden');
END;
CREATE TRIGGER live_cert_history_chain BEFORE INSERT ON live_certification_head_history FOR EACH ROW
WHEN NOT EXISTS (SELECT 1 FROM live_certification_head c
       WHERE c.head_identity_digest = NEW.head_identity_digest AND c.head_epoch = NEW.head_epoch AND c.head_digest = NEW.head_digest
         AND c.certified_fingerprint_digest = NEW.certified_fingerprint_digest
         AND c.published_at_utc = NEW.published_at_utc AND c.row_digest = NEW.row_digest)
   OR EXISTS (SELECT 1 FROM live_certification_head_history d WHERE d.head_digest = NEW.head_digest
       OR (d.head_identity_digest = NEW.head_identity_digest AND d.head_epoch = NEW.head_epoch))
   OR (NEW.head_epoch > 1 AND NOT EXISTS (SELECT 1 FROM live_certification_head_history h
       WHERE h.head_identity_digest = NEW.head_identity_digest AND h.head_epoch = NEW.head_epoch - 1))
BEGIN
    SELECT RAISE(ABORT, 'live_cert_history_chain_broken');
END;
CREATE TRIGGER live_cert_history_no_update BEFORE UPDATE ON live_certification_head_history FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'live_cert_history_is_append_only');
END;
CREATE TRIGGER live_cert_history_no_delete BEFORE DELETE ON live_certification_head_history FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'live_cert_history_is_append_only');
END;
"""


class LiveCertHeadError(ClosedValidationError):
    """Durable live-certification head operation failed closed (redacted)."""


class LiveCertHeadConflictError(LiveCertHeadError):
    """Linearizable CAS lost: the current head is not the caller's expected predecessor."""


class LiveCertHeadRegressionError(LiveCertHeadError):
    """A database trigger blocked an epoch regression, same-epoch fork, skip, delete or history rewrite."""


class LiveCertHeadTamperError(LiveCertHeadError):
    """Persisted row, history or schema failed integrity verification."""


class LiveCertHeadNotInstalledError(LiveCertHeadError):
    """The live certification head schema is not installed."""


@dataclass(frozen=True, slots=True)
class HeadDialect:
    """Statement dialect for the SQLite and PostgreSQL head backends."""

    name: str
    placeholder: str
    begin_write: str
    begin_read: str

    def sql(self, text: str) -> str:
        return text if self.placeholder == "?" else text.replace("?", self.placeholder)


SQLITE_HEAD_DIALECT: Final[HeadDialect] = HeadDialect("sqlite", "?", "BEGIN IMMEDIATE", "BEGIN")
POSTGRESQL_HEAD_DIALECT: Final[HeadDialect] = HeadDialect(
    "postgresql", "%s", "BEGIN ISOLATION LEVEL READ COMMITTED", "BEGIN READ ONLY ISOLATION LEVEL REPEATABLE READ"
)


def _digest(domain: str, payload: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(canonicalize_jcs({"domain": domain, **payload})).hexdigest()


@dataclass(frozen=True, slots=True)
class LiveCertHeadIdentity:
    """``(tenant, binding, scope, driver, canonical_query_digest)`` key of one protected current head."""

    tenant_ref: str
    binding_ref: str
    resource_scope_ref: str
    driver_id: str
    canonical_query_digest: str

    def __post_init__(self) -> None:
        validate_opaque_ref(self.tenant_ref, field_name="identity.tenant_ref", expected_prefix="tenant")
        validate_opaque_ref(self.binding_ref, field_name="identity.binding_ref", expected_prefix="binding")
        validate_opaque_ref(self.resource_scope_ref, field_name="identity.resource_scope_ref", expected_prefix="scope")
        if type(self.driver_id) is not str or _DRIVER_RE.fullmatch(self.driver_id) is None:
            raise LiveCertHeadError("identity.driver_id: invalid driver id")
        validate_sha256_prefixed(self.canonical_query_digest, field_name="identity.canonical_query_digest")

    def to_dict(self) -> dict[str, str]:
        return {k: getattr(self, k) for k in ("tenant_ref", "binding_ref", "resource_scope_ref", "driver_id", "canonical_query_digest")}

    def digest(self) -> str:
        return _digest(_IDENTITY_DOMAIN, self.to_dict())


def compute_row_digest(identity: LiveCertHeadIdentity, epoch: int, head: ArtifactLocator, transition: ArtifactLocator,
                       certificate: ArtifactLocator, fingerprint: str, published_at_utc: str) -> str:
    """Domain-separated digest binding every persisted head column."""
    return _digest(_ROW_DOMAIN, {
        "identity_digest": identity.digest(), "head_epoch": epoch, "head": head.to_dict(), "transition": transition.to_dict(),
        "certificate": certificate.to_dict(), "certified_fingerprint_digest": fingerprint, "published_at_utc": published_at_utc,
    })


@dataclass(frozen=True, slots=True)
class LiveCertHeadRow:
    """Verified current head row."""

    identity: LiveCertHeadIdentity
    head_epoch: int
    head_locator: ArtifactLocator
    transition_locator: ArtifactLocator
    certificate_locator: ArtifactLocator
    certified_fingerprint_digest: str
    published_at_utc: str
    row_digest: str


@dataclass(frozen=True, slots=True)
class LiveCertHistoryRow:
    """Verified append-only history entry."""

    head_epoch: int
    head_digest: str
    certified_fingerprint_digest: str
    published_at_utc: str
    row_digest: str


@dataclass(frozen=True, slots=True)
class HeadAdvance:
    """Signed head produced inside the CAS critical section (checked by ``validate_head_advance`` before any write)."""

    head_locator: ArtifactLocator
    transition_locator: ArtifactLocator
    certificate_locator: ArtifactLocator
    certified_fingerprint_digest: str
    published_at_utc: str


def validate_head_advance(adv: object) -> HeadAdvance:
    """Reject any proposed head its own readback would refuse: exact locator types, fingerprint digest, timestamp."""
    if type(adv) is not HeadAdvance:
        raise LiveCertHeadError("compare_and_set: build must return HeadAdvance")
    for name, schema in (("head_locator", HEAD_SCHEMA), ("transition_locator", TRANSITION_SCHEMA), ("certificate_locator", CERTIFICATE_SCHEMA)):
        loc = getattr(adv, name)
        if type(loc) is not ArtifactLocator or loc.artifact_type != schema:
            raise LiveCertHeadError(f"head_advance.{name}: expected locator of {schema!r}")
        ArtifactLocator.from_dict(loc.to_dict(), expected_type=schema)
    validate_sha256_prefixed(adv.certified_fingerprint_digest, field_name="head_advance.certified_fingerprint_digest")
    validate_envelope_timestamp_utc(adv.published_at_utc, field_name="head_advance.published_at_utc")
    return adv


def _loc_json(raw: object, schema: str) -> ArtifactLocator:
    if type(raw) is not str:
        raise LiveCertHeadTamperError("live_cert_head: non-text locator column")
    loc = ArtifactLocator.from_dict(loads_strict_json(raw.encode("utf-8")), expected_type=schema)
    if canonicalize_jcs(loc.to_dict()).decode("utf-8") != raw:
        raise LiveCertHeadTamperError("live_cert_head: non-canonical locator column")
    return loc


def decode_head_row(row: Sequence[Any]) -> LiveCertHeadRow:
    """Decode and integrity-check one head row (identity digest, locator digests, row digest)."""
    if len(row) != 14:
        raise LiveCertHeadTamperError("live_cert_head: unexpected column count")
    ident_dig, tenant, binding, scope, driver, query, epoch, head_json, head_dig, trn_json, cert_json, fp, published, row_dig = row
    try:
        identity = LiveCertHeadIdentity(tenant, binding, scope, driver, query)
        if type(epoch) is not int or not (1 <= epoch <= MAX_JCS_SAFE_INT):
            raise LiveCertHeadTamperError("live_cert_head: invalid head_epoch")
        head, trn, cert = _loc_json(head_json, HEAD_SCHEMA), _loc_json(trn_json, TRANSITION_SCHEMA), _loc_json(cert_json, CERTIFICATE_SCHEMA)
        validate_sha256_prefixed(fp, field_name="certified_fingerprint_digest")
        checked_pub = validate_envelope_timestamp_utc(published, field_name="published_at_utc")
    except LiveCertHeadTamperError:
        raise
    except ClosedValidationError as exc:
        raise LiveCertHeadTamperError(f"live_cert_head: tampered row ({type(exc).__name__})") from None
    expected = compute_row_digest(identity, epoch, head, trn, cert, fp, checked_pub)
    if ident_dig != identity.digest() or head_dig != head.content_digest or row_dig != expected:
        raise LiveCertHeadTamperError("live_cert_head: digest mismatch on head readback")
    return LiveCertHeadRow(identity, epoch, head, trn, cert, fp, checked_pub, expected)


def decode_history_row(row: Sequence[Any]) -> LiveCertHistoryRow:
    """Decode one ``(epoch, head digest, fingerprint, published, row digest)`` history entry."""
    if len(row) != 6 or type(row[1]) is not int:
        raise LiveCertHeadTamperError("live_cert_head: malformed history row")
    return LiveCertHistoryRow(row[1], row[2], row[3], row[4], row[5])


def verify_history(history: Sequence[LiveCertHistoryRow], head: LiveCertHeadRow | None) -> None:
    """History is contiguous ``1..N`` (one row per epoch) and its tail equals every shared member of the current head."""
    if head is None:
        if history:
            raise LiveCertHeadTamperError("live_cert_head: history without current head")
        return
    if not history:
        raise LiveCertHeadTamperError("live_cert_head: current head without history")
    if [h.head_epoch for h in history] != list(range(1, len(history) + 1)):
        raise LiveCertHeadTamperError("live_cert_head: non-contiguous history")
    if history[-1] != LiveCertHistoryRow(head.head_epoch, head.head_locator.content_digest, head.certified_fingerprint_digest,
                                         head.published_at_utc, head.row_digest):
        raise LiveCertHeadTamperError("live_cert_head: current head diverges from history tail")


def split_sqlite_ddl(ddl: str) -> tuple[str, ...]:
    """Split SQLite DDL keeping ``CREATE TRIGGER ... BEGIN ... END;`` blocks intact."""
    stmts: list[str] = []
    buf: list[str] = []
    in_trigger = False
    for line in ddl.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        buf.append(line)
        upper = stripped.upper()
        in_trigger = in_trigger or upper.startswith("CREATE TRIGGER ")
        if (in_trigger and upper == "END;") or (not in_trigger and stripped.endswith(";")):
            stmts.append("\n".join(buf))
            buf.clear()
            in_trigger = False
    if buf:
        stmts.append("\n".join(buf))
    return tuple(stmts)


def _normalized_sql(text: str) -> str:
    return " ".join(text.split()).rstrip("; ")


def _expected_sqlite_objects() -> dict[str, str]:
    """``{name: normalized CREATE statement}`` exactly as ``sqlite_master`` must report it."""
    return {stmt.split()[2]: _normalized_sql(stmt) for stmt in split_sqlite_ddl(SQLITE_DDL)}


def _quiet(action: Callable[[], Any]) -> None:
    try:
        action()
    except Exception:  # noqa: BLE001 - cleanup must not mask the primary outcome
        pass


class LiveCertHeadStore:
    """Linearizable epoch-CAS store for protected ``live_certification_head/v1`` rows."""

    def __init__(self, connect: ConnectionFactory, dialect: HeadDialect) -> None:
        if not callable(connect):
            raise LiveCertHeadError("connect: expected connection factory callable")
        if type(dialect) is not HeadDialect or dialect not in (SQLITE_HEAD_DIALECT, POSTGRESQL_HEAD_DIALECT):
            raise LiveCertHeadError("dialect: expected SQLITE_HEAD_DIALECT or POSTGRESQL_HEAD_DIALECT")
        self._connect, self._dialect = connect, dialect

    @property
    def dialect(self) -> HeadDialect:
        return self._dialect

    def _run_tx(self, *, write: bool, lock_key: str | None, fn: Callable[[Any], Any]) -> Any:
        try:
            conn = self._connect()
        except Exception as exc:  # noqa: BLE001 - redact DSN / driver text
            raise LiveCertHeadError(f"live_cert_head: connection failed ({type(exc).__name__})") from None
        try:
            cur = conn.cursor()
            try:
                self._enforce_sqlite_pragmas(cur)
                cur.execute(self._dialect.begin_write if write else self._dialect.begin_read)
                try:
                    self._prepare_tx(cur, write=write, lock_key=lock_key)
                    result = fn(cur)
                    cur.execute("COMMIT")
                    return result
                except BaseException:
                    _quiet(lambda: cur.execute("ROLLBACK"))
                    raise
            finally:
                _quiet(cur.close)
        except ClosedValidationError:
            raise
        except Exception as exc:  # noqa: BLE001 - redact driver / SQL errors
            self._raise_redacted(exc)
        finally:
            _quiet(conn.close)

    def _enforce_sqlite_pragmas(self, cur: Any) -> None:
        """Set and read back the per-connection pragmas (``foreign_keys`` is a silent no-op inside a transaction)."""
        if self._dialect.name != "sqlite":
            return
        for pragma in SQLITE_PRAGMAS:
            cur.execute(f"PRAGMA {pragma} = ON")
            cur.execute(f"PRAGMA {pragma}")
            row = cur.fetchone()
            if row is None or row[0] != 1:
                raise LiveCertHeadError(f"live_cert_head: sqlite connection cannot enforce {pragma}")

    def _prepare_tx(self, cur: Any, *, write: bool, lock_key: str | None) -> None:
        if self._dialect.name != "postgresql":
            return
        cur.execute("SET LOCAL lock_timeout = '5s'")
        cur.execute("SET LOCAL statement_timeout = '30s'" if write else "SET LOCAL statement_timeout = '15s'")
        cur.execute("SELECT pg_catalog.current_schema()")
        row = cur.fetchone()
        if row is None or type(row[0]) is not str or not row[0] or row[0].startswith("pg_temp"):
            raise LiveCertHeadError("live_cert_head: permanent current_schema required")
        if lock_key is not None:
            dig = hashlib.sha256(f"{_LOCK_DOMAIN}|{row[0]}|{lock_key}".encode("utf-8")).digest()
            cur.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)", (int.from_bytes(dig[:8], "big", signed=True),))

    def _raise_redacted(self, exc: BaseException) -> None:
        msg, kind = str(exc).lower(), type(exc).__name__.lower()
        if "no such table" in msg or "undefinedtable" in kind or ("relation" in msg and "does not exist" in msg):
            raise LiveCertHeadNotInstalledError("live_cert_head: schema not installed") from None
        if any(m in msg for m in _REGRESSION_MARKERS):
            raise LiveCertHeadRegressionError("live_cert_head: database trigger blocked regression, fork or rewrite") from None
        if any(m in msg or m in kind for m in _CONFLICT_MARKERS):
            raise LiveCertHeadConflictError("live_cert_head: concurrent head publication conflict") from None
        raise LiveCertHeadError(f"live_cert_head: backend error ({type(exc).__name__})") from None

    def install_schema(self) -> bool:
        """Install tables + triggers if absent; verify them if present. Returns ``True`` when created."""
        return bool(self._run_tx(write=True, lock_key="__install__", fn=self._install_in_cursor))

    def _install_in_cursor(self, cur: Any) -> bool:
        if self._dialect.name == "sqlite":
            cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'live_certification_head%'")
            tables = {r[0] for r in cur.fetchall()}
            if not tables:
                for stmt in split_sqlite_ddl(SQLITE_DDL):
                    cur.execute(stmt)
                return True
            self._verify_sqlite_schema(cur, tables)
            return False
        cur.execute("SELECT c.relname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = pg_catalog.current_schema() AND c.relname LIKE 'live_certification_head%%' AND c.relkind = 'r'")
        if not {r[0] for r in cur.fetchall()}:
            cur.execute(PG_SQL_PATH.read_text(encoding="utf-8"))
            return True
        self._verify_pg_schema(cur)
        return False

    def _verify_sqlite_schema(self, cur: Any, tables: set[str]) -> None:
        cur.execute("SELECT name, sql FROM sqlite_master WHERE type IN ('table', 'trigger') AND name LIKE 'live_cert%'")
        found = {r[0]: _normalized_sql(r[1]) for r in cur.fetchall()}
        if tables != _TABLES or found != _expected_sqlite_objects():
            raise LiveCertHeadTamperError("live_cert_head: partial or tampered sqlite schema")

    def _verify_pg_schema(self, cur: Any) -> None:
        cur.execute("SELECT t.tgname, t.tgenabled FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid "
                    "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = pg_catalog.current_schema() "
                    "AND c.relname LIKE 'live_certification_head%%' AND NOT t.tgisinternal")
        rows = cur.fetchall()
        if {r[0] for r in rows} != PG_TRIGGERS or any(r[1] != "A" for r in rows):
            raise LiveCertHeadTamperError("live_cert_head: partial, disabled or tampered PostgreSQL triggers")

    def verify_schema(self) -> None:
        """Fail closed unless every table and (ENABLE ALWAYS) trigger is present."""
        def _check(cur: Any) -> None:
            if self._dialect.name == "sqlite":
                cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'live_certification_head%'")
                self._verify_sqlite_schema(cur, {r[0] for r in cur.fetchall()})
            else:
                self._verify_pg_schema(cur)

        self._run_tx(write=False, lock_key=None, fn=_check)

    def _select_head(self, cur: Any, identity_digest: str, *, for_update: bool) -> LiveCertHeadRow | None:
        suffix = " FOR UPDATE" if for_update and self._dialect.name == "postgresql" else ""
        cur.execute(self._dialect.sql(f"SELECT {_COLS} FROM live_certification_head WHERE head_identity_digest = ?{suffix}"), (identity_digest,))  # noqa: S608
        row = cur.fetchone()
        return None if row is None else decode_head_row(tuple(row))

    def read_head(self, identity: LiveCertHeadIdentity) -> LiveCertHeadRow | None:
        """Read and verify the current head (row digest + history tail) for ``identity``."""
        if type(identity) is not LiveCertHeadIdentity:
            raise LiveCertHeadError("identity: expected LiveCertHeadIdentity")
        return self._run_tx(write=False, lock_key=None, fn=lambda cur: self._read_verified(cur, identity)[0])

    def list_history(self, identity: LiveCertHeadIdentity) -> tuple[LiveCertHistoryRow, ...]:
        """Return the verified contiguous history for ``identity``."""
        if type(identity) is not LiveCertHeadIdentity:
            raise LiveCertHeadError("identity: expected LiveCertHeadIdentity")
        return self._run_tx(write=False, lock_key=None, fn=lambda cur: self._read_verified(cur, identity)[1])

    def _read_verified(
        self, cur: Any, identity: LiveCertHeadIdentity, *, for_update: bool = False,
    ) -> tuple[LiveCertHeadRow | None, tuple[LiveCertHistoryRow, ...]]:
        head = self._select_head(cur, identity.digest(), for_update=for_update)
        if head is not None and head.identity != identity:
            raise LiveCertHeadTamperError("live_cert_head: identity columns diverge from identity digest")
        cur.execute(self._dialect.sql(  # noqa: S608
            f"SELECT {_HIST_COLS} FROM live_certification_head_history WHERE head_identity_digest = ? ORDER BY head_epoch ASC"
        ), (identity.digest(),))
        history = tuple(decode_history_row(tuple(r)) for r in cur.fetchall())
        verify_history(history, head)
        return head, history

    def compare_and_set(
        self, identity: LiveCertHeadIdentity, *, expected_previous: ArtifactLocator | None,
        build: Callable[[int, LiveCertHeadRow | None], HeadAdvance],
    ) -> LiveCertHeadRow:
        """Linearizable CAS: iff the current head equals ``expected_previous``, publish ``build(epoch, current)``."""
        if type(identity) is not LiveCertHeadIdentity or not callable(build):
            raise LiveCertHeadError("compare_and_set: expected LiveCertHeadIdentity and build callable")
        if expected_previous is not None and (type(expected_previous) is not ArtifactLocator or expected_previous.artifact_type != HEAD_SCHEMA):
            raise LiveCertHeadError("compare_and_set: expected_previous must be a live_certification_head locator or None")
        return self._run_tx(write=True, lock_key=identity.digest(), fn=lambda cur: self._cas_in_cursor(cur, identity, expected_previous, build))

    def _cas_in_cursor(self, cur: Any, identity: LiveCertHeadIdentity, expected_previous: ArtifactLocator | None,
                       build: Callable[[int, LiveCertHeadRow | None], HeadAdvance]) -> LiveCertHeadRow:
        current = self._read_verified(cur, identity, for_update=True)[0]
        observed = None if current is None else current.head_locator
        if observed != expected_previous:
            raise LiveCertHeadConflictError("live_cert_head: CAS lost (current head is not the expected predecessor)")
        epoch = 1 if current is None else current.head_epoch + 1
        adv = validate_head_advance(build(epoch, current))
        row_dig = compute_row_digest(identity, epoch, adv.head_locator, adv.transition_locator, adv.certificate_locator,
                                     adv.certified_fingerprint_digest, adv.published_at_utc)
        values = (identity.digest(), *identity.to_dict().values(), epoch,
                  canonicalize_jcs(adv.head_locator.to_dict()).decode("utf-8"), adv.head_locator.content_digest,
                  canonicalize_jcs(adv.transition_locator.to_dict()).decode("utf-8"),
                  canonicalize_jcs(adv.certificate_locator.to_dict()).decode("utf-8"),
                  adv.certified_fingerprint_digest, adv.published_at_utc, row_dig)
        self._write_row(cur, current, values)
        cur.execute(self._dialect.sql(f"INSERT INTO live_certification_head_history ({_HIST_COLS}) VALUES (?, ?, ?, ?, ?, ?)"),  # noqa: S608
                    (identity.digest(), epoch, adv.head_locator.content_digest, adv.certified_fingerprint_digest, adv.published_at_utc, row_dig))
        written = LiveCertHeadRow(identity, epoch, adv.head_locator, adv.transition_locator, adv.certificate_locator,
                                  adv.certified_fingerprint_digest, adv.published_at_utc, row_dig)
        self._require_persisted(cur, written)
        return written

    def _require_persisted(self, cur: Any, written: LiveCertHeadRow) -> None:
        """Before COMMIT: the stored head and its whole history decode, verify and equal the row just written."""
        persisted = self._read_verified(cur, written.identity)[0]
        if persisted != written:
            raise LiveCertHeadTamperError("live_cert_head: persisted row differs from the published head")

    def _write_row(self, cur: Any, current: LiveCertHeadRow | None, values: tuple[Any, ...]) -> None:
        if current is None:
            marks = ", ".join("?" * len(values))
            cur.execute(self._dialect.sql(f"INSERT INTO live_certification_head ({_COLS}) VALUES ({marks})"), values)  # noqa: S608
            return
        cur.execute(self._dialect.sql(
            "UPDATE live_certification_head SET head_epoch = ?, head_locator_json = ?, head_digest = ?, transition_locator_json = ?, "
            "certificate_locator_json = ?, certified_fingerprint_digest = ?, published_at_utc = ?, row_digest = ? "
            "WHERE head_identity_digest = ? AND head_epoch = ? AND head_digest = ?"
        ), (*values[6:], values[0], current.head_epoch, current.head_locator.content_digest))
        if getattr(cur, "rowcount", None) != 1:
            raise LiveCertHeadConflictError("live_cert_head: concurrent modification (CAS predicate matched no row)")
