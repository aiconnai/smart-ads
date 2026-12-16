"""Opt-in Stage-5 tests that need the REAL SQL of 002_decomposition_head.sql (PostgreSQL 16+)."""
from __future__ import annotations

from pathlib import Path
import threading
import time
from typing import Any

import pytest

psycopg = pytest.importorskip("psycopg", reason="psycopg (v3) is required for real PostgreSQL tests")

from tests.d4_runtime._harness import NOW, Harness, build_harness, constant_clock  # noqa: E402
from tests.d4_runtime._stage5 import (  # noqa: E402
    FORK_1, GENESIS, HEAD_1, HEAD_2, HEAD_3, at, recording_runtime, state, swap,
)
from tools.d4_runtime import NotInstalledError, PostgresProtectedRuntime, RuntimeUnavailableError, admin  # noqa: E402
from tools.d4_runtime.registers import DecompositionCas  # noqa: E402
from tools.d4_runtime import registers  # noqa: E402
from tools.governance.decomposition_runtime import HEAD, Floor  # noqa: E402
from tools.governance.jcs import canonicalize  # noqa: E402
from tools.governance.locator import make_locator  # noqa: E402
from tools.runtime_ops.ledger_events import (  # noqa: E402
    _insert_next_ledger_event, export_ledger_events, read_ledger_event_sql,
)

pytestmark = pytest.mark.postgres
CAS_SIGNATURE = (
    "smart_ads_d4.cas_decomposition_head(text, text, text, text, text, bigint, text, text, text, text, "
    "bigint, text, bigint, text)"
)
UPDATE = "UPDATE smart_ads_d4.installation SET "


@pytest.fixture
def h(pg, tmp_path: Path) -> Harness:
    return build_harness("pg-real", tmp_path, pg)


def _text(locator: dict[str, Any]) -> str:
    return canonicalize(locator).decode()


def _direct(conn: Any, h: Harness, **change: Any) -> bool:
    """Call the SQL function itself (no adapter checks); defaults advance HEAD_1 to HEAD_2."""
    values = dict(
        decomposition_head_register=h.pins.decomposition_head_register,
        checkpoint_register=h.pins.checkpoint_register, head_register=h.pins.head_register,
        old_floor=(0, None, "v:2"), expected_head_locator=_text(h.head_locator),
        old_decomposition_head_locator=_text(HEAD_1), old_decomposition_floor_epoch=1,
        new_decomposition_head_locator=_text(HEAD_2), new_decomposition_floor_epoch=2,
        clock_lower=NOW.lower_utc, entity_ref="unused",
    )
    cas = DecompositionCas(**{**values, **change})
    with conn.cursor() as cur:
        cur.execute(registers.DECOMPOSITION_CAS_SQL, cas.params(h.pins.installation_authority, h.pins.cell_id))
        result = cur.fetchone()[0]
    conn.commit()
    return result


# -- the SQL function and the guards ---------------------------------------------------------------
def test_sql_cas_returns_false_for_each_single_mismatch_and_writes_nothing(h: Harness) -> None:
    swap(h, h.runtime())
    before, conn = state(h), h.connect_runtime()
    try:
        for change in (
            {"old_floor": (0, None, "v:1")}, {"old_floor": (1, None, "v:2")},
            {"old_floor": (0, "sha256:" + "2" * 64, "v:2")},
            {"expected_head_locator": _text(make_locator(HEAD, b"other"))},
            {"old_decomposition_head_locator": _text(FORK_1)}, {"old_decomposition_head_locator": None},
            {"old_decomposition_floor_epoch": 2, "new_decomposition_floor_epoch": 3},
            {"old_decomposition_head_locator": None, "old_decomposition_floor_epoch": 0,
             "new_decomposition_head_locator": _text(HEAD_1), "new_decomposition_floor_epoch": 1},
        ):
            assert _direct(conn, h, **change) is False, change
            assert state(h) == before
        assert _direct(conn, h) is True
    finally:
        conn.close()
    assert state(h) == (Floor(0, None, "v:3"), (HEAD_2, 2))


def test_sql_cas_raises_for_rollback_gap_and_wrong_or_null_registers(h: Harness) -> None:
    rt = h.runtime()
    swap(h, rt)
    swap(h, rt, floor=Floor(0, None, "v:2"), old=HEAD_1, old_epoch=1, new=HEAD_2)
    before, conn = state(h), h.connect_runtime()
    try:
        for change, code in (
            ({"old_decomposition_floor_epoch": 0, "new_decomposition_floor_epoch": 1}, "SAD09"),
            ({"new_decomposition_floor_epoch": 3}, "SAD11"),
            ({"new_decomposition_head_locator": None}, "SAD11"),
            ({"old_decomposition_floor_epoch": None}, "SAD11"),
            *(({name: value}, "SAD05") for value in ("other", None)
              for name in ("decomposition_head_register", "checkpoint_register", "head_register")),
        ):
            with pytest.raises(psycopg.Error) as info:
                _direct(conn, h, **change)
            conn.rollback()
            assert info.value.sqlstate == code, change
    finally:
        conn.close()
    assert state(h) == before


def test_sql_cas_returns_false_to_the_stale_proposer_of_a_different_head(h: Harness) -> None:
    """Both callers saw epoch 1 and propose epoch 2; the loser holds stale state, not a fork."""
    swap(h, h.runtime())
    winner, loser = h.connect_runtime(), h.connect_runtime()
    try:
        assert _direct(winner, h) is True
        before = state(h)
        # An older clock sample does not turn the ordinary conflict into an error either.
        for clock in (NOW.lower_utc, "2000-01-01T00:00:00Z"):
            assert _direct(loser, h, new_decomposition_head_locator=_text(FORK_1), clock_lower=clock) is False
        assert loser.execute("SELECT 1").fetchone() == (1,)  # the transaction is still usable
    finally:
        winner.close()
        loser.close()
    assert state(h) == before == (Floor(0, None, "v:3"), (HEAD_2, 2))


def test_sql_cas_returns_false_to_a_proposer_that_waited_for_the_row_lock(pg, h: Harness) -> None:
    swap(h, h.runtime())
    winner, loser = h.connect_runtime(), h.connect_runtime()
    pid, results = loser.info.backend_pid, []

    def lose() -> None:
        try:
            results.append(_direct(loser, h, new_decomposition_head_locator=_text(FORK_1)))
        except psycopg.Error as exc:
            results.append(exc)
    try:
        winner.execute(registers.LOCK_SQL, (h.pins.installation_authority, h.pins.cell_id))
        thread = threading.Thread(target=lose)
        thread.start()
        deadline = time.monotonic() + 30
        while pg.scalar("SELECT wait_event_type FROM pg_stat_activity WHERE pid = %s", (pid,)) != "Lock":
            assert time.monotonic() < deadline, "the loser never waited for the row lock"
            time.sleep(0.02)
        assert _direct(winner, h) is True
        thread.join(timeout=30)
    finally:
        winner.close()
        loser.close()
    assert results == [False] and state(h) == (Floor(0, None, "v:3"), (HEAD_2, 2))


def test_sql_cas_rejects_a_missing_or_regressing_clock_and_accepts_an_equal_one(pg, h: Harness) -> None:
    swap(h, h.runtime())
    before, conn = state(h), h.connect_runtime()
    watermark = "SELECT last_clock_lower_utc FROM smart_ads_d4.installation"
    stored = pg.scalar(watermark)
    try:
        for clock in (None, "", "2000-01-01T00:00:00Z", at(0).lower_utc):
            with pytest.raises(psycopg.Error) as info:
                _direct(conn, h, clock_lower=clock)
            conn.rollback()
            assert info.value.sqlstate == "SAD08", clock
            assert state(h) == before and pg.scalar(watermark) == stored
        with pytest.raises(psycopg.Error, match="invalid clock watermark") as info:
            _direct(conn, h, clock_lower="2027-02-30T00:00:00Z")  # later than the watermark, but no such day
        conn.rollback()
        assert info.value.sqlstate == "SAD08" and state(h) == before and pg.scalar(watermark) == stored
        assert stored == NOW.lower_utc and _direct(conn, h, clock_lower=stored) is True
        later = "2026-09-07T11:00:00Z"
        assert _direct(
            conn, h, old_floor=(0, None, "v:3"), old_decomposition_head_locator=_text(HEAD_2),
            old_decomposition_floor_epoch=2, new_decomposition_head_locator=_text(HEAD_3),
            new_decomposition_floor_epoch=3, clock_lower=later) is True
        assert pg.scalar(watermark) == later
    finally:
        conn.close()


@pytest.mark.parametrize(("statement", "params", "code"), [
    (UPDATE + "decomposition_floor_epoch = 1, decomposition_head_locator = %s", (_text(HEAD_1),), "SAD09"),
    (UPDATE + "decomposition_floor_epoch = 0, decomposition_head_locator = NULL", (), "SAD09"),
    (UPDATE + "decomposition_head_locator = %s", (_text(FORK_1),), "SAD10"),
    (UPDATE + "decomposition_floor_epoch = 4, decomposition_head_locator = %s", (_text(HEAD_3),), "SAD11"),
    (UPDATE + "decomposition_floor_epoch = 3, decomposition_head_locator = %s", (_text(make_locator(HEAD, b"x")),), "23514"),
    (UPDATE + "decomposition_floor_epoch = 3, decomposition_head_locator = '{}'", (), "23514"),
    ("DELETE FROM smart_ads_d4.installation", (), "SAD08"),
    ("TRUNCATE smart_ads_d4.installation", (), "SAD08"),
])
def test_guards_hold_even_for_the_owner(pg, h: Harness, statement: str, params: tuple[Any, ...], code: str) -> None:
    rt = h.runtime()
    swap(h, rt)
    swap(h, rt, floor=Floor(0, None, "v:2"), old=HEAD_1, old_epoch=1, new=HEAD_2)
    owner = pg.connect("smart_ads_d4_owner")
    try:
        with pytest.raises(psycopg.Error) as info:
            owner.execute(statement, params)
        assert info.value.sqlstate == code
    finally:
        owner.rollback()
        owner.close()
    assert state(h) == (Floor(0, None, "v:3"), (HEAD_2, 2))


def test_stage5_functions_are_executable_only_by_the_runtime_role(pg, h: Harness) -> None:
    for signature in (CAS_SIGNATURE, "smart_ads_d4.lock_state(text, text)"):
        definer, config = pg.row(f"SELECT prosecdef, proconfig FROM pg_proc WHERE oid = '{signature}'::regprocedure")
        assert definer is True and config == ["search_path=pg_catalog, pg_temp"]
        allowed = {
            role: pg.scalar("SELECT has_function_privilege(%s::text, %s::text, 'EXECUTE')", (role, signature))
            for role in ("public", "smart_ads_d4_runtime", "smart_ads_d4_admin")
        }
        assert allowed == {"public": False, "smart_ads_d4_runtime": True, "smart_ads_d4_admin": False}
    assert pg.scalar(
        "SELECT tgenabled::text FROM pg_trigger WHERE tgname = 'installation_decomposition_guard_row'") == "A"


# -- migration ---------------------------------------------------------------------------------------
def test_an_existing_001_installation_is_upgraded_in_place(pg_without_stage5, tmp_path: Path) -> None:
    pg = pg_without_stage5
    h = build_harness("pg-real", tmp_path, pg)
    rt = h.runtime()
    assert h.cas(rt, GENESIS, Floor(1, h.head_digest, "v:1")) is True
    floor = Floor(1, h.head_digest, "v:2")
    with pytest.raises(NotInstalledError, match="002_decomposition_head.sql"):
        swap(h, rt, floor=floor)
    conn = pg.connect()
    try:
        admin.apply_decomposition_schema(conn)
        assert state(h) == (floor, (None, 0))
        with pytest.raises(RuntimeUnavailableError, match="42710"):  # not idempotent, all or nothing
            admin.apply_decomposition_schema(conn)
    finally:
        conn.close()
    swap(h, rt, floor=floor)
    assert state(h) == (Floor(1, h.head_digest, "v:3"), (HEAD_1, 1))


# -- concurrency -------------------------------------------------------------------------------------
def test_stage5_and_floor_cas_race_on_one_version_and_exactly_one_wins(h: Harness) -> None:
    workers = 12
    runtimes, barrier = [h.runtime() for _ in range(workers)], threading.Barrier(workers)
    wins: list[str] = []
    errors: list[str] = []

    def work(index: int) -> None:
        barrier.wait(timeout=60)
        try:
            if index % 2:
                if h.cas(runtimes[index], GENESIS, Floor(1, h.head_digest, "v:1")):
                    wins.append("floor")
            else:
                swap(h, runtimes[index])
                wins.append("stage5")
        except BaseException as exc:  # noqa: BLE001 - compared below
            errors.append(str(exc))
    threads = [threading.Thread(target=work, args=(n,)) for n in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)
    assert len(wins) == 1 and set(errors) <= {"runtime: protected CAS conflict on decomposition head or floor"}
    floor, (_, epoch) = state(h)
    assert floor.version == "v:2" and (floor.epoch, epoch) == ((1, 0) if wins == ["floor"] else (0, 1))


def test_competing_stage5_cas_hits_lock_timeout_while_verification_runs(h: Harness) -> None:
    impatient = PostgresProtectedRuntime(h.connect_runtime, h.pins, clock_provider=constant_clock(), lock_timeout_ms=250)
    seen: list[BaseException] = []

    def check(*_: Any) -> None:
        try:
            swap(h, impatient, new=FORK_1)
        except BaseException as exc:  # noqa: BLE001 - asserted below
            seen.append(exc)
    swap(h, h.runtime(), post_lock_check=check)
    assert len(seen) == 1 and isinstance(seen[0], RuntimeUnavailableError) and "55P03" in str(seen[0])
    assert state(h) == (Floor(0, None, "v:2"), (HEAD_1, 1))


# -- the real hash-chained ledger as the injected recorder ---------------------------------------------
def test_events_fit_the_real_ledger_event_table_and_chain(pg, h: Harness) -> None:
    conn = pg.connect()
    with conn, conn.cursor() as cur:
        cur.execute("SET LOCAL search_path = smart_ads_d4")
        cur.execute(read_ledger_event_sql())
        cur.execute("GRANT SELECT, INSERT ON smart_ads_d4.ledger_event TO smart_ads_d4_runtime")

    def record(cur: Any, kind: str, event: str, ref: str, nonce: str | None, at_utc: str) -> None:
        _insert_next_ledger_event(cur, "smart_ads_d4", runtime_kind=kind, event_type=event, entity_ref=ref,
                                  nonce=nonce, recorded_at_utc=at_utc)
    rt = recording_runtime(h, record)
    swap(h, rt)
    swap(h, rt, floor=Floor(0, None, "v:2"), old=HEAD_1, old_epoch=1, new=HEAD_2)
    events = export_ledger_events(
        lambda: psycopg.connect(pg.dsn, autocommit=True, options="-c search_path=smart_ads_d4"))
    register = h.pins.decomposition_head_register
    assert [event.entity_ref for event in events] == [f"{register}#epoch:1@v:2", f"{register}#epoch:2@v:3"]
