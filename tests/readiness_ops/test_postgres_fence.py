"""Persistent writer fence: pure contracts always, real exclusivity on the disposable PostgreSQL 18 when opted in."""
from __future__ import annotations

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import re
from threading import Event
from time import monotonic, sleep
from types import SimpleNamespace
from typing import Any

import pytest

from smart_ads.contracts.scalars import ClosedValidationError
from tests.readiness_ops import test_live_certification_service as heads
from tests.readiness_ops.test_ceremony_identity import cycle, packet, role_keys, setup  # noqa: F401 - fixtures
from tests.readiness_ops.test_custody import _race
from tools.readiness_ops.ceremony_identity import _digest
from tools.readiness_ops.live_certification_db import POSTGRESQL_HEAD_DIALECT, LiveCertHeadStore
from tools.readiness_ops.postgres_fence import (
    FENCE_TRIGGERS,
    SQL_PATH,
    FencedCursor,
    FencedWriter,
    FenceConflictError,
    FenceDuplicateEffectError,
    FenceError,
    FenceLostError,
    FenceOutcomeUnknownError,
    FenceTamperError,
    FenceUnavailableError,
    PostgresFence,
    WriterLease,
    fence_effect,
    fenced_connection_factory,
)

CEREMONY, HEAD, PAYLOAD = ("sha256:" + c * 64 for c in "abc")
SECRET = "postgresql://admin:hunter2@db.internal/fence"
SINK = "INSERT INTO fence_sink (ceremony_digest, marker) VALUES (%s, %s)"


class _Fake:
    """Connection and cursor in one object. It fails on the statement that starts with ``fail_on``."""

    rowcount = 1

    def __init__(self, fail_on: str = "\0", exc: Exception | None = None) -> None:
        self.fail_on, self.exc, self.log = fail_on, exc, []

    def cursor(self) -> _Fake:
        return self

    def execute(self, sql: str, params: Any = None) -> None:
        self.log.append(sql)
        if sql.startswith(self.fail_on):
            raise self.exc

    def close(self) -> None:
        self.log.append("closed")


def _never() -> Any:
    pytest.fail("no connection may be opened for invalid input")


# Pure contracts


def test_connection_failure_is_redacted_and_unavailable() -> None:
    def broken() -> Any:
        raise RuntimeError(SECRET)

    with pytest.raises(FenceUnavailableError) as caught:
        PostgresFence(broken).status(CEREMONY)
    assert "hunter2" not in str(caught.value) and caught.value.__suppress_context__


def test_commit_without_answer_is_unknown_but_a_reported_rollback_is_not() -> None:
    lost = _Fake("COMMIT", ConnectionError(SECRET))
    with pytest.raises(FenceOutcomeUnknownError) as caught:
        PostgresFence(lambda: lost).revoke(CEREMONY, expected_generation=1)
    assert "hunter2" not in str(caught.value) and lost.log[-1] == "closed"

    refused = RuntimeError(SECRET)
    refused.sqlstate = "23514"
    with pytest.raises(FenceError) as caught:
        PostgresFence(lambda: _Fake("COMMIT", refused)).revoke(CEREMONY, expected_generation=1)
    assert not isinstance(caught.value, FenceOutcomeUnknownError) and "hunter2" not in str(caught.value)


def test_failure_before_commit_rolls_back() -> None:
    fake = _Fake("UPDATE", RuntimeError(SECRET))
    with pytest.raises(FenceError, match="operation failed"):
        PostgresFence(lambda: fake).revoke(CEREMONY, expected_generation=1)
    assert fake.log[-2:] == ["ROLLBACK", "closed"] and "COMMIT" not in fake.log


def test_invalid_input_is_refused_before_connecting(cycle: Any) -> None:  # noqa: F811
    _, initial, inspect = cycle
    sealed, fence = inspect(), PostgresFence(_never)
    first = initial["checkpoint_digest"]
    for inspection, digest in ((initial, sealed["checkpoint_digest"]), (sealed, sealed["checkpoint_digest"]),
                               ({}, first), (dict(initial, status="BLOCKED"), first)):
        with pytest.raises(FenceError):
            fence.enroll(inspection, digest)
    writer = FencedWriter(_never, WriterLease(CEREMONY, 1, "token"))
    with pytest.raises(FenceConflictError):
        writer.advance(initial, first)
    for generation in (0, True, "1"):
        with pytest.raises(FenceError):
            fence.replace(CEREMONY, expected_generation=generation, expected_head_digest=HEAD)
    for table in ("Sink", "a;b", 'x"y', "ceremony_writer_fence", ""):
        with pytest.raises(FenceError):
            fence.protect_destination(table)
    for lease in (None, WriterLease(CEREMONY, 0, "token"), WriterLease(CEREMONY, 1, "")):
        with pytest.raises(ClosedValidationError):
            FencedWriter(_never, lease)


def test_lease_token_is_absent_from_its_representation() -> None:
    assert "sensitive" not in repr(WriterLease(CEREMONY, 1, "sensitive"))


@pytest.mark.parametrize("sql", ["COMMIT", " rollback", "BEGIN", "SAVEPOINT s", "DO $$ BEGIN END $$", "CALL p()",
                                 "SET x = 1", "SELECT 1; COMMIT", "DROP TABLE t", "/* x */ COMMIT", b"SELECT 1"])
def test_destination_callback_cannot_control_the_transaction(sql: Any) -> None:
    fake = _Fake()
    view = FencedCursor(fake)
    with pytest.raises(FenceError, match="single DML"):
        view.execute(sql)
    assert fake.log == []
    view.close()
    with pytest.raises(FenceError, match="after its transaction"):
        view.execute("SELECT 1")


def test_adapted_store_needs_an_explicit_transaction() -> None:
    fake = _Fake()
    cur = fenced_connection_factory(lambda: fake, WriterLease(CEREMONY, 1, "token"), expected_head_digest=HEAD,
                                    effect_id="effect", payload_digest=PAYLOAD)().cursor()
    with pytest.raises(FenceError, match="explicit transaction"):
        cur.execute("INSERT INTO t VALUES (1)")
    assert fake.log == []
    cur.execute("BEGIN READ ONLY ISOLATION LEVEL REPEATABLE READ")
    cur.execute("COMMIT")
    assert len(fake.log) == 2
    # Registration fails on this fake: the write transaction must stay unusable except for ROLLBACK.
    with pytest.raises(FenceError):
        cur.execute("BEGIN")
    assert fake.log[3:5] == ["SET LOCAL lock_timeout = '5s'", "SET LOCAL statement_timeout = '30s'"]
    with pytest.raises(FenceError, match="explicit transaction"):
        cur.execute("INSERT INTO t VALUES (1)")
    cur.execute("ROLLBACK")


def test_schema_declares_every_guard_as_always_and_pins_search_path() -> None:
    sql = SQL_PATH.read_text(encoding="utf-8")
    assert "NON-PRODUCTION" in sql
    assert set(re.findall(r"^CREATE TRIGGER (\w+)", sql, re.M)) == FENCE_TRIGGERS
    assert set(re.findall(r"ENABLE ALWAYS TRIGGER (\w+);", sql)) == FENCE_TRIGGERS
    assert sql.count("CREATE FUNCTION") == sql.count("SET search_path = pg_catalog, pg_temp")


# Disposable PostgreSQL


def _sql(connect: Any, sql: str, params: tuple[Any, ...] | None = None) -> list[Any]:
    conn = connect()
    try:
        cur = conn.cursor()
        cur.execute(sql, params)
        return cur.fetchall() if cur.description is not None else []
    finally:
        conn.close()


@pytest.fixture
def db(cycle: Any) -> Iterator[SimpleNamespace]:  # noqa: F811
    from tests.provider_runtime._support import _pg_connect, postgres_provider_schema

    _, initial, inspect = cycle
    with postgres_provider_schema(apply_migrations=False) as spec:
        def connect() -> Any:
            return _pg_connect(spec)

        fence = PostgresFence(connect)
        assert fence.install_schema() is True and fence.install_schema() is False
        _sql(connect, "CREATE TABLE fence_sink (ceremony_digest TEXT NOT NULL, marker TEXT NOT NULL)")
        assert fence.protect_destination("fence_sink") is True
        assert fence.protect_destination("fence_sink") is False
        yield SimpleNamespace(connect=connect, fence=fence, initial=initial, inspect=inspect,
                              ceremony=initial["ceremony_digest"], first=initial["checkpoint_digest"])


def _put(ceremony: str, marker: str) -> Any:
    return lambda cur: cur.execute(SINK, (ceremony, marker))


def _write(db: SimpleNamespace, lease: WriterLease, marker: str, *, head: str | None = None, connect: Any = None) -> Any:
    return FencedWriter(connect or db.connect, lease).write(
        head or db.first, "effect:" + marker, PAYLOAD, _put(lease.ceremony_digest, marker))


def _markers(db: SimpleNamespace) -> list[str]:
    return [row[0] for row in _sql(db.connect, "SELECT marker FROM fence_sink ORDER BY marker")]


def _replace(db: SimpleNamespace, generation: int, head: str | None = None) -> WriterLease:
    return db.fence.replace(db.ceremony, expected_generation=generation, expected_head_digest=head or db.first)


def test_races_have_one_winner_and_no_duplicate_effect(db: SimpleNamespace) -> None:
    old = _race(lambda: db.fence.enroll(db.initial, db.first))
    current = _race(lambda: _replace(db, 1))
    assert (old.generation, current.generation) == (1, 2)
    # Two processes sharing one lease still produce one effect.
    receipt = _race(lambda: _write(db, current, "one"))
    assert receipt.generation == 2 and _markers(db) == ["one"]
    with pytest.raises(FenceDuplicateEffectError):
        _write(db, current, "one")
    forged = WriterLease(db.ceremony, 2, old.token)
    for lease in (old, forged):
        with pytest.raises(FenceLostError):
            _write(db, lease, "stale")
    assert _markers(db) == ["one"] and db.fence.reconcile_effect(db.ceremony, "effect:stale") is None


def _wait_for_blocked_replacement(db: SimpleNamespace, writer_pid: int) -> None:
    deadline = monotonic() + 4
    query = "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE %s = ANY(pg_blocking_pids(pid)))"
    while not _sql(db.connect, query, (writer_pid,))[0][0]:
        assert monotonic() < deadline, "replacement did not wait for the writer"
        sleep(0.01)


def test_replacement_waits_for_the_writer_already_in_its_transaction(db: SimpleNamespace) -> None:
    old = db.fence.enroll(db.initial, db.first)
    entered, release = Event(), Event()
    pids = []

    def apply(cur: FencedCursor) -> None:
        cur.execute("SELECT pg_backend_pid()")
        pids.append(cur.fetchone()[0])
        _put(db.ceremony, "inflight")(cur)
        entered.set()
        if not release.wait(timeout=15):
            raise RuntimeError("test barrier")

    with ThreadPoolExecutor(max_workers=2) as pool:
        writing = pool.submit(FencedWriter(db.connect, old).write, db.first, "effect:inflight", PAYLOAD, apply)
        try:
            assert entered.wait(timeout=15)
            replacing = pool.submit(_replace, db, 1)
            _wait_for_blocked_replacement(db, pids[0])
            assert not replacing.done() and _markers(db) == []
        finally:
            release.set()
        assert writing.result(timeout=20).generation == 1
        current = replacing.result(timeout=20)
    with pytest.raises(FenceLostError):
        _write(db, old, "late")
    _write(db, current, "next")
    assert _markers(db) == ["inflight", "next"]


def test_restart_keeps_revocation_and_the_stale_writer_out(db: SimpleNamespace) -> None:
    old = db.fence.enroll(db.initial, db.first)
    db.fence.revoke(db.ceremony, expected_generation=1)
    # New objects built only from retained scalars stand for restarted processes.
    restarted = WriterLease(old.ceremony_digest, old.generation, old.token)
    supervisor = PostgresFence(db.connect)
    assert supervisor.status(db.ceremony).lease_state == "revoked"
    for _ in range(2):
        with pytest.raises(FenceLostError):
            _write(db, restarted, "revoked")
    with pytest.raises(FenceConflictError):
        supervisor.enroll(db.initial, db.first)
    current = supervisor.replace(db.ceremony, expected_generation=1, expected_head_digest=db.first)
    with pytest.raises(FenceConflictError):
        supervisor.revoke(db.ceremony, expected_generation=1)
    with pytest.raises(FenceLostError):
        _write(db, restarted, "stale")
    _write(db, current, "current")
    assert _markers(db) == ["current"]


def test_authority_restart_invalidates_the_lease_until_replacement(db: SimpleNamespace) -> None:
    old = db.fence.enroll(db.initial, db.first)
    sealed = db.inspect()
    # The disposable server cannot restart here, so the stored start instant is made to differ instead.
    guard = "ALTER TABLE ceremony_writer_fence {} TRIGGER ceremony_fence_update_guard"
    _sql(db.connect, guard.format("DISABLE"))
    with pytest.raises(FenceTamperError):
        db.fence.install_schema()
    _sql(db.connect, "UPDATE ceremony_writer_fence SET authority = '0'")
    _sql(db.connect, guard.format("ENABLE ALWAYS"))
    assert db.fence.status(db.ceremony).authority_current is False
    with pytest.raises(FenceLostError):
        _write(db, old, "lost")
    with pytest.raises(FenceLostError):
        FencedWriter(db.connect, old).advance(sealed, sealed["checkpoint_digest"])
    _write(db, _replace(db, 1), "recovered")
    assert _markers(db) == ["recovered"] and db.fence.status(db.ceremony).authority_current is True


def test_rollback_leaves_neither_effect_nor_destination_row(db: SimpleNamespace) -> None:
    lease = db.fence.enroll(db.initial, db.first)
    writer = FencedWriter(db.connect, lease)

    def crash(cur: FencedCursor) -> None:
        _put(db.ceremony, "retry")(cur)
        raise RuntimeError(SECRET)

    def swallow(cur: FencedCursor) -> None:
        _put(db.ceremony, "retry")(cur)
        with pytest.raises(Exception, match="division"):
            cur.execute("SELECT 1 / 0")

    for apply in (crash, swallow):
        with pytest.raises(FenceError) as caught:
            writer.write(db.first, "effect:retry", PAYLOAD, apply)
        assert "hunter2" not in str(caught.value)
        assert _markers(db) == [] and db.fence.reconcile_effect(db.ceremony, "effect:retry") is None
    _write(db, lease, "retry")
    assert _markers(db) == ["retry"]


def test_destination_itself_refuses_unfenced_writes(db: SimpleNamespace) -> None:
    lease = db.fence.enroll(db.initial, db.first)
    _write(db, lease, "kept")
    row = (db.ceremony, "direct")
    for sql, params in ((SINK, row), ("UPDATE fence_sink SET marker = 'x'", None), ("DELETE FROM fence_sink", None),
                        ("TRUNCATE fence_sink", None), ("DELETE FROM ceremony_writer_effect", None),
                        ("DELETE FROM ceremony_writer_fence", None),
                        ("UPDATE ceremony_writer_fence SET generation = 9", None)):
        with pytest.raises(Exception, match="ceremony_fence_"):
            _sql(db.connect, sql, params)
    with pytest.raises(Exception, match="ceremony_fence_lease_lost"):
        _sql(db.connect, "INSERT INTO ceremony_writer_effect (ceremony_digest, effect_id, generation, head_digest, "
             "payload_digest, lease_proof) VALUES (%s, 'forged', 1, %s, %s, 'guess')", (db.ceremony, db.first, PAYLOAD))
    assert _markers(db) == ["kept"]


def test_caller_owned_transaction(db: SimpleNamespace) -> None:
    lease = db.fence.enroll(db.initial, db.first)
    args = dict(expected_head_digest=db.first, payload_digest=PAYLOAD)
    conn = db.connect()
    try:
        cur = conn.cursor()
        with pytest.raises(FenceError, match="open transaction"):
            fence_effect(cur, lease, effect_id="autocommit", **args)
        cur.execute("BEGIN")
        receipt = fence_effect(cur, lease, effect_id="owned", **args)
        cur.execute(SINK, (db.ceremony, "owned"))
        cur.execute("COMMIT")
        with pytest.raises(Exception, match="ceremony_fence_destination_unfenced"):
            cur.execute(SINK, (db.ceremony, "after"))
    finally:
        conn.close()
    assert db.fence.reconcile_effect(db.ceremony, "owned") == receipt
    assert db.fence.reconcile_effect(db.ceremony, "autocommit") is None and _markers(db) == ["owned"]


class _LostAck:
    """The server commits, the caller never receives the answer."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def cursor(self) -> _LostAck:
        return _LostAck(self._inner.cursor())

    def execute(self, sql: str, params: Any = None) -> None:
        self._inner.execute(sql, params)
        if sql == "COMMIT":
            raise ConnectionError(SECRET)


def test_unavailability_and_lost_acknowledgement(db: SimpleNamespace) -> None:
    lease = db.fence.enroll(db.initial, db.first)

    def terminated(cur: FencedCursor) -> None:
        _put(db.ceremony, "cut")(cur)
        pid = cur.execute("SELECT pg_backend_pid()").fetchone()[0]
        assert _sql(db.connect, "SELECT pg_terminate_backend(%s, 5000)", (pid,)) == [(True,)]
        cur.execute("SELECT 1")

    with pytest.raises(FenceUnavailableError):
        FencedWriter(db.connect, lease).write(db.first, "effect:cut", PAYLOAD, terminated)
    assert db.fence.reconcile_effect(db.ceremony, "effect:cut") is None and _markers(db) == []
    with pytest.raises(FenceOutcomeUnknownError):
        _write(db, lease, "acked", connect=lambda: _LostAck(db.connect()))
    receipt = db.fence.reconcile_effect(db.ceremony, "effect:acked")
    assert receipt is not None and receipt.payload_digest == PAYLOAD
    with pytest.raises(FenceDuplicateEffectError):
        _write(db, lease, "acked")
    assert _markers(db) == ["acked"]


def test_ceremonies_are_isolated(db: SimpleNamespace) -> None:
    other = deepcopy(db.initial)
    other["checkpoint"]["ceremony_digest"] = other["ceremony_digest"] = CEREMONY
    other["checkpoint_digest"] = _digest(other["checkpoint"])
    a, b = db.fence.enroll(db.initial, db.first), db.fence.enroll(other, other["checkpoint_digest"])
    with pytest.raises(FenceLostError):
        _write(db, WriterLease(CEREMONY, 1, a.token), "cross", head=other["checkpoint_digest"])
    with pytest.raises(FenceError, match="database guard"):
        FencedWriter(db.connect, a).write(db.first, "effect:cross", PAYLOAD, _put(CEREMONY, "cross"))
    db.fence.revoke(db.ceremony, expected_generation=1)
    with pytest.raises(FenceLostError):
        _write(db, a, "same")
    _write(db, b, "same", head=other["checkpoint_digest"])
    _write(db, _replace(db, 1), "same")  # the identifier is unique per ceremony, not globally
    assert _markers(db) == ["same", "same"]


def test_advance_moves_the_head_once(db: SimpleNamespace) -> None:
    old = db.fence.enroll(db.initial, db.first)
    lease, sealed = _replace(db, 1), db.inspect()
    tip = sealed["checkpoint_digest"]
    with pytest.raises(FenceLostError):
        FencedWriter(db.connect, old).advance(sealed, tip)
    _race(lambda: (FencedWriter(db.connect, lease).advance(sealed, tip), True)[1])
    status = db.fence.status(db.ceremony)
    assert (status.head_digest, status.generation, status.checkpoint) == (tip, 2, sealed["checkpoint"])
    with pytest.raises(FenceConflictError):
        _write(db, lease, "old-head")
    with pytest.raises(FenceConflictError):
        _replace(db, 2)
    _write(db, lease, "tip", head=tip)
    assert _markers(db) == ["tip"]


def test_real_certification_head_store_commits_with_its_effect(db: SimpleNamespace) -> None:
    plain = LiveCertHeadStore(db.connect, POSTGRESQL_HEAD_DIALECT)
    plain.install_schema()
    old = db.fence.enroll(db.initial, db.first)

    def store(lease: WriterLease, effect_id: str) -> LiveCertHeadStore:
        return LiveCertHeadStore(fenced_connection_factory(
            db.connect, lease, expected_head_digest=db.first, effect_id=effect_id, payload_digest=PAYLOAD,
        ), POSTGRESQL_HEAD_DIALECT)

    def publish(target: LiveCertHeadStore, previous: Any = None, tag: str = "b") -> Any:
        return target.compare_and_set(heads._IDENT, expected_previous=previous, build=lambda *_: heads._advance(tag))

    current = _replace(db, 1)
    with pytest.raises(FenceLostError):
        publish(store(old, "publish:1"))
    assert plain.read_head(heads._IDENT) is None
    fenced = store(current, "publish:1")
    row = publish(fenced)
    assert fenced.read_head(heads._IDENT) == row  # read-only transactions need no new effect
    with pytest.raises(FenceDuplicateEffectError):
        publish(fenced, row.head_locator, "e")
    # A CAS refused by the store also leaves its effect unrecorded.
    with pytest.raises(heads.LiveCertHeadConflictError):
        publish(store(current, "publish:2"))
    assert db.fence.reconcile_effect(db.ceremony, "publish:2") is None
    assert db.fence.reconcile_effect(db.ceremony, "publish:1").generation == 2
    assert plain.read_head(heads._IDENT) == row


def test_destination_checks_final_row(db):
    lease = db.fence.enroll(db.initial, db.first)
    _sql(db.connect, f"""CREATE FUNCTION rewrite_sink() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN NEW.ceremony_digest := '{CEREMONY}'; RETURN NEW; END; $$""")
    _sql(db.connect, "CREATE TRIGGER z_rewrite BEFORE INSERT ON fence_sink "
                     "FOR EACH ROW EXECUTE FUNCTION rewrite_sink()")
    with pytest.raises(FenceError, match="database guard"):
        _write(db, lease, "rewrite")
    assert not _markers(db) and db.fence.reconcile_effect(db.ceremony, "effect:rewrite") is None
