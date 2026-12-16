"""The injected `tx_event_recorder` is atomic with both CAS operations."""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from tests.d4_runtime._fake_pg import EVENT_SQL, SECRET
from tests.d4_runtime._harness import NOW, Harness, build_harness, constant_clock
from tests.d4_runtime._stage5 import FORK_1, GENESIS, HEAD_1, at, raised_while_handling, recording_runtime, rendered, state, swap
from tools.d4_runtime import (
    NOT_INSTALLED, PostgresProtectedRuntime, ProtectedRuntimeError, RuntimeUnavailableError, open_protected_runtime,
)
from tools.d4_runtime.errors import CommitOutcomeUnknownError
from tools.d4_runtime.registers import RecorderCursor
from tools.governance.decomposition_runtime import Floor

UNTOUCHED = (GENESIS, (None, 0))


def _sink(cur: Any, *event: Any) -> None:
    cur.execute(EVENT_SQL, event)


def _floor_cas(h: Harness, rt: Any) -> Any:
    rt.authenticated_clock()  # a floor CAS is timestamped with the last authenticated sample
    return h.cas(rt, GENESIS, Floor(1, h.head_digest, "v:1"))


OPERATIONS: dict[str, Callable[[Harness, Any], Any]] = {"floor": _floor_cas, "stage5": swap}


@pytest.fixture(params=["pg-fake", pytest.param("pg-real", marks=pytest.mark.postgres)])
def h(request: pytest.FixtureRequest, tmp_path: Path) -> Harness:
    if request.param == "pg-fake":
        return build_harness("pg-fake", tmp_path)
    pg = request.getfixturevalue("pg")
    conn = pg.connect()
    with conn, conn.cursor() as cur:
        cur.execute(
            "CREATE TABLE smart_ads_d4.test_events (id bigint GENERATED ALWAYS AS IDENTITY, "
            "runtime_kind text, event_type text, entity_ref text, nonce text, recorded_at_utc text)")
        cur.execute("GRANT INSERT ON smart_ads_d4.test_events TO smart_ads_d4_runtime")
    harness = build_harness("pg-real", tmp_path, pg)
    harness.world["pg"] = pg
    return harness


def _events(h: Harness) -> list[tuple[Any, ...]]:
    if h.server is not None:
        return h.server.recorded
    conn = h.world["pg"].connect()
    with conn, conn.cursor() as cur:
        cur.execute("SELECT runtime_kind, event_type, entity_ref, nonce, recorded_at_utc "
                    "FROM smart_ads_d4.test_events ORDER BY id")
        return [tuple(row) for row in cur.fetchall()]


def test_each_committed_cas_records_exactly_one_d4_event(h: Harness) -> None:
    rt = recording_runtime(h, _sink, at(8))
    assert _floor_cas(h, rt) is True
    swap(h, rt, floor=Floor(1, h.head_digest, "v:2"))
    pins = h.pins
    assert _events(h) == [
        ("d4", "d4_floor_cas", f"{pins.checkpoint_register}#v:2", None, at(8).lower_utc),
        ("d4", "d4_floor_cas", f"{pins.decomposition_head_register}#epoch:1@v:3", None, at(8).lower_utc),
    ]


def test_a_cas_that_does_not_swap_records_nothing(h: Harness) -> None:
    rt = recording_runtime(h, _sink)
    rt.authenticated_clock()
    assert h.cas(rt, Floor(0, None, "v:7"), Floor(1, h.head_digest, "v:7")) is False
    with pytest.raises(ProtectedRuntimeError, match="CAS conflict"):
        swap(h, rt, floor=Floor(0, None, "v:7"))
    assert _events(h) == [] and state(h) == UNTOUCHED


@pytest.mark.parametrize("operation", OPERATIONS)
def test_recorder_failure_rolls_back_the_cas_and_the_event(h: Harness, operation: str) -> None:
    def fail(cur: Any, *event: Any) -> None:
        _sink(cur, *event)
        raise RuntimeError(f"ledger down, dsn password={SECRET}")
    with pytest.raises(RuntimeUnavailableError) as info:
        OPERATIONS[operation](h, recording_runtime(h, fail))
    assert SECRET not in str(info.value) and info.value.__cause__ is None
    assert _events(h) == [] and state(h) == UNTOUCHED


@pytest.mark.parametrize("operation", OPERATIONS)
def test_a_swallowed_database_error_never_reports_a_rolled_back_cas_as_done(h: Harness, operation: str) -> None:
    def swallow(cur: Any, *_: Any) -> None:
        try:
            cur.execute("THIS IS NOT SQL")  # passes the cursor view; the server rejects it
        except Exception:  # noqa: BLE001 - the defect under test: the transaction is now aborted
            pass
    with pytest.raises(RuntimeUnavailableError, match="25P02"):
        OPERATIONS[operation](h, recording_runtime(h, swallow))
    assert state(h) == UNTOUCHED


TX_CONTROL = [
    "COMMIT", "commit;", " \n\tCommit WORK", "END", "ABORT", "ROLLBACK", "ROLLBACK TO SAVEPOINT s", "SAVEPOINT s",
    "RELEASE s", "BEGIN", "START TRANSACTION", "PREPARE TRANSACTION 'x'", "COMMIT PREPARED 'x'",
]
NOT_ONE_PLAIN_STATEMENT = [
    "SELECT 1; COMMIT", ";COMMIT", "SELECT 1;;", "/* note */ COMMIT", "/* /* */ */ COMMIT", "-- note\nCOMMIT",
    "SELECT ';'", "", "(SELECT 1)", b"COMMIT", None,
]
FORBIDDEN_ATTRIBUTES = ["connection", "conn", "close", "copy", "executemany", "nextset", "_tx"]


@pytest.mark.parametrize("swallowed", [False, True], ids=["raised", "swallowed"])
@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("attempt", [
    lambda cur: cur.execute("COMMIT"), lambda cur: cur.execute("INSERT INTO t VALUES (1); COMMIT"),
    lambda cur: cur.connection.commit(), lambda cur: cur.close(),
], ids=["commit-sql", "multi-statement", "connection", "close"])
def test_a_recorder_cannot_end_the_transaction_through_its_cursor(
    h: Harness, attempt: Callable[[Any], Any], operation: str, swallowed: bool,
) -> None:
    def end(cur: Any, *event: Any) -> None:
        _sink(cur, *event)
        try:
            attempt(cur)
        except ProtectedRuntimeError:
            if not swallowed:
                raise
    with pytest.raises(ProtectedRuntimeError, match="^runtime: event recorder ") as info:
        OPERATIONS[operation](h, recording_runtime(h, end))
    assert not isinstance(info.value, RuntimeUnavailableError)  # a definite outcome: nothing was written
    assert _events(h) == [] and state(h) == UNTOUCHED


class _Driver:
    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []
        self.connection, self.conn, self.rowcount = object(), object(), 1

    def execute(self, *args: Any) -> "_Driver":
        self.calls.append(args)
        return self

    def fetchone(self) -> tuple[int]:
        return (1,)

    def fetchall(self) -> list[tuple[int]]:
        return [(1,)]


@pytest.mark.parametrize("sql", TX_CONTROL + NOT_ONE_PLAIN_STATEMENT, ids=repr)
def test_refused_sql_never_reaches_the_driver_and_is_remembered(sql: Any) -> None:
    driver = _Driver()
    view = RecorderCursor(driver)
    message = "attempted transaction control" if sql in TX_CONTROL else "must be one plain statement"
    with pytest.raises(ProtectedRuntimeError, match=message):
        view.execute(sql)
    with pytest.raises(ProtectedRuntimeError, match=message):
        view.raise_if_refused()
    assert driver.calls == []


@pytest.mark.parametrize("name", FORBIDDEN_ATTRIBUTES)
def test_forbidden_attributes_fail_even_behind_a_getattr_default(name: str) -> None:
    view = RecorderCursor(_Driver())
    with pytest.raises(ProtectedRuntimeError, match="forbidden cursor attribute"):
        getattr(view, name, None)
    with pytest.raises(ProtectedRuntimeError, match="forbidden cursor attribute"):
        view.raise_if_refused()


def test_plain_statements_pass_through_without_exposing_the_driver_cursor() -> None:
    driver = _Driver()
    view = RecorderCursor(driver)
    assert view.execute("SELECT 1;") is view  # chaining must not hand out the real cursor
    view.execute("INSERT INTO t VALUES (%s)", ("a; COMMIT",))
    assert driver.calls == [("SELECT 1;",), ("INSERT INTO t VALUES (%s)", ("a; COMMIT",))]
    assert (view.fetchone(), view.fetchall(), view.rowcount) == ((1,), [(1,)], 1)
    view.raise_if_refused()


@pytest.mark.parametrize("also_refused", [False, True])
@pytest.mark.parametrize("ending", ["commit", "rollback"])
def test_ending_the_transaction_behind_the_cursor_makes_the_outcome_unknown(
    h: Harness, ending: str, also_refused: bool,
) -> None:
    opened: list[Any] = []

    def connect() -> Any:
        opened.append(h.connect_runtime())
        return opened[-1]

    def end(cur: Any, *_: Any) -> None:
        getattr(opened[-1], ending)()  # the recorder kept its own reference to the connection
        if also_refused:
            with pytest.raises(ProtectedRuntimeError):
                cur.execute("COMMIT")
    rt = PostgresProtectedRuntime(connect, h.pins, clock_provider=constant_clock(), tx_event_recorder=end)
    with pytest.raises(CommitOutcomeUnknownError, match="event recorder ended the CAS transaction"):
        swap(h, rt)
    assert state(h)[1] == ((HEAD_1, 1) if ending == "commit" else (None, 0))


def _shared_connection_runtime(h: Harness, recorder: Callable[[Any, Any], None]) -> Any:
    """Runtime whose recorder also gets the raw connection of the CAS that it is recording."""
    opened: list[Any] = []

    def connect() -> Any:
        opened.append(h.connect_runtime())
        return opened[-1]
    return PostgresProtectedRuntime(
        connect, h.pins, clock_provider=constant_clock(),
        tx_event_recorder=lambda cur, *_: recorder(cur, opened[-1]))


def _bad_sql(cur: Any, *, swallow: bool) -> None:
    try:
        cur.execute("THIS IS NOT SQL")
    except Exception:  # noqa: BLE001 - leaves the current transaction aborted
        if not swallow:
            raise


class _Interrupt(BaseException):
    pass


def _raise(error: BaseException) -> None:
    raise error


AFTER_ENDING: dict[str, Callable[[Any, Any], None]] = {
    "error": lambda cur, conn: _raise(RuntimeError(f"ledger down, dsn password={SECRET}")),
    "adapter-error": lambda cur, conn: _raise(ProtectedRuntimeError("runtime: ledger refused")),
    "interrupt": lambda cur, conn: _raise(_Interrupt()),
    "refused": lambda cur, conn: cur.execute("COMMIT"),
    # The probe now sees 25P02, but the aborted transaction is a NEW one: the CAS is committed.
    "new-transaction-aborted": lambda cur, conn: _bad_sql(cur, swallow=False),
    "new-transaction-aborted-swallowed": lambda cur, conn: _bad_sql(cur, swallow=True),
}


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("after", AFTER_ENDING)
def test_a_recorder_that_commits_and_then_fails_makes_the_outcome_unknown(
    h: Harness, after: str, operation: str,
) -> None:
    def record(cur: Any, conn: Any) -> None:
        conn.commit()
        AFTER_ENDING[after](cur, conn)
    with pytest.raises(CommitOutcomeUnknownError, match="^runtime: event recorder ended the CAS transaction$") as info:
        OPERATIONS[operation](h, _shared_connection_runtime(h, record))
    assert info.value.__cause__ is None and info.value.__context__ is None
    assert state(h) != UNTOUCHED  # the CAS is durable although the recorder failed


@pytest.mark.postgres
@pytest.mark.parametrize("fails", [True, False])
@pytest.mark.parametrize("h", ["pg-real"], indirect=True)
def test_a_connection_closed_by_the_recorder_makes_the_outcome_unknown(h: Harness, fails: bool) -> None:
    def record(cur: Any, conn: Any) -> None:
        conn.commit()
        conn.close()
        if fails:
            raise RuntimeError("ledger down")
    with pytest.raises(CommitOutcomeUnknownError, match="event recorder ended"):
        swap(h, _shared_connection_runtime(h, record))
    assert state(h)[1] == (HEAD_1, 1)


@pytest.mark.parametrize("error", [RuntimeError(SECRET), ProtectedRuntimeError("runtime: ledger refused"), _Interrupt()],
                         ids=lambda error: type(error).__name__)
def test_a_failure_after_a_database_error_stays_definite_and_unchained(h: Harness, error: BaseException) -> None:
    """The CAS transaction itself is aborted (25P02): it rolls back, so the recorder's error is the outcome."""
    def record(cur: Any, *_: Any) -> None:
        try:
            cur.execute("THIS IS NOT SQL")
        except Exception as exc:
            raise error from exc
    expected = _Interrupt if isinstance(error, _Interrupt) else ProtectedRuntimeError
    with pytest.raises(expected) as info:
        swap(h, recording_runtime(h, record))
    assert not isinstance(info.value, CommitOutcomeUnknownError) and SECRET not in str(info.value)
    if expected is ProtectedRuntimeError:
        assert info.value.__cause__ is None and info.value.__context__ is None
    assert state(h) == UNTOUCHED


OUTER = "outer-handler-secret"


def _fail_chained(error: BaseException) -> Callable[..., None]:
    def record(cur: Any, *event: Any) -> None:
        _sink(cur, *event)
        try:
            raise OSError(f"dsn password={SECRET}")
        except OSError as exc:
            raise error from exc
    return record


def _swallow_bad_sql(cur: Any, *_: Any) -> None:
    _bad_sql(cur, swallow=True)


def _swallow_refusal(cur: Any, *event: Any) -> None:
    _sink(cur, *event)
    with pytest.raises(ProtectedRuntimeError):
        cur.execute("COMMIT")


def _interrupt_with_note(cur: Any, *event: Any) -> None:
    _sink(cur, *event)
    err = _Interrupt("stop")
    err.add_note(f"secret={SECRET}")
    raise err


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("make_recorder,expected", [
    (lambda: _fail_chained(ValueError(SECRET)), RuntimeUnavailableError),
    (lambda: _fail_chained(ProtectedRuntimeError("runtime: ledger refused")), ProtectedRuntimeError),
    (lambda: _fail_chained(_Interrupt()), _Interrupt),
    (lambda: _interrupt_with_note, _Interrupt),
    (lambda: _swallow_bad_sql, RuntimeUnavailableError),
    (lambda: _swallow_refusal, ProtectedRuntimeError),
], ids=["error", "adapter-error", "interrupt", "interrupt-note", "aborted", "refused"])
def test_a_recorder_failure_never_shows_the_exception_its_caller_is_handling(
    h: Harness, make_recorder: Callable[[], Any], expected: type[BaseException], operation: str,
) -> None:
    rt = recording_runtime(h, make_recorder())
    raised = raised_while_handling(OUTER, expected, lambda: OPERATIONS[operation](h, rt))
    assert type(raised) is expected
    assert raised.__cause__ is None and raised.__context__ is None
    assert OUTER not in rendered(raised) and SECRET not in rendered(raised)
    assert _events(h) == [] and state(h) == UNTOUCHED


@pytest.mark.parametrize("operation", OPERATIONS)
def test_without_a_recorder_nothing_changes(h: Harness, operation: str) -> None:
    OPERATIONS[operation](h, recording_runtime(h, None))
    assert _events(h) == [] and state(h) != UNTOUCHED


def test_floor_cas_without_a_clock_sample_fails_closed_only_when_recording(h: Harness) -> None:
    with pytest.raises(ProtectedRuntimeError, match="event timestamp unavailable"):
        h.cas(recording_runtime(h, _sink), GENESIS, Floor(1, h.head_digest, "v:1"))
    assert _events(h) == [] and state(h) == UNTOUCHED
    assert h.cas(recording_runtime(h, None), GENESIS, Floor(1, h.head_digest, "v:1")) is True


def test_event_is_written_after_the_cas_and_before_the_commit(tmp_path: Path) -> None:
    h = build_harness("pg-fake", tmp_path)
    rt = recording_runtime(h, _sink)
    h.server.events.clear()
    swap(h, rt)
    assert h.server.events == ["lock", "stage5-cas", "event", "commit"]


def test_factory_passes_the_recorder_and_refuses_a_non_callable_one(tmp_path: Path) -> None:
    h = build_harness("pg-fake", tmp_path)
    ports = dict(connection_factory=h.connect_runtime, pins=h.pins, clock_provider=lambda: NOW)
    assert open_protected_runtime(**ports, tx_event_recorder="not-callable") is NOT_INSTALLED
    swap(h, open_protected_runtime(**ports, tx_event_recorder=_sink), new=FORK_1)
    assert len(h.server.recorded) == 1
