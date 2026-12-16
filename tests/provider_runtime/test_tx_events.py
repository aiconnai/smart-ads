"""Transition events share the ledger transaction; ``40001``/``40P01`` aborts are counted, never retried."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
import hashlib
from typing import Any

import pytest

from smart_ads.contracts.jcs import MAX_JCS_SAFE_INT
from smart_ads.contracts.scalars import ClosedValidationError, parse_timestamp_utc_micros
from tests.provider_runtime._support import ProviderBackendSpec, _pg_connect, exec_raw, open_ledger
from tests.provider_runtime._world import T_EXEC, T_FIN, T_RES, build_world, make_clock, ts6
from tests.provider_runtime.test_restoration_quarantine import _BoolVerifier, _make_reconciliation
from tools.provider_runtime import ReservationLedger, TxEventRecorderError
from tools.provider_runtime import reservation_ledger as ledger_module
from tools.provider_runtime.backends import POSTGRESQL_DIALECT, pg_commit
from tools.provider_runtime.executor import execute_live_call
from tools.provider_runtime.ports import (
    AmbiguousExternalEffectError, LedgerIntegrityError, LedgerTransitionError, RecoveryBlockedError,
    ReservationConflictError,
)
from tools.provider_runtime.quarantine import quarantine_event_ref
from tools.provider_runtime.reservation_ledger import (
    PHASE_CLAIMED, PHASE_DISPATCH_STARTED, PHASE_RESERVED, ReservationKey,
)
from tools.provider_runtime.tx_events import is_recordable_ref, utc_from_micros
from tools.runtime_ops.ledger_events import _validate_ref

_SECRET = "postgresql://svc:hunter2@db.internal/prod"
_KEY = ReservationKey("sha256:" + "1" * 64, "nonce-fake")


class _Recorder:
    """Keeps every call; optionally fails on one event type after proving the cursor is usable."""

    def __init__(self, fail_on: str | None = None, error: BaseException | None = None) -> None:
        self.events: list[tuple[str, str, str, str | None, str]] = []
        self.fail_on = fail_on
        self.error = error or RuntimeError(_SECRET)

    def __call__(
        self, cur: Any, runtime_kind: str, event_type: str, entity_ref: str, nonce: str | None, at: str,
    ) -> None:
        cur.execute("SELECT 1")
        assert cur.fetchone()[0] == 1
        if event_type == self.fail_on:
            raise self.error
        self.events.append((runtime_kind, event_type, entity_ref, nonce, at))

    @property
    def types(self) -> list[str]:
        return [e[1] for e in self.events]


def _open(spec: ProviderBackendSpec, **kwargs: Any) -> ReservationLedger:
    if spec.kind == "sqlite":
        return ReservationLedger(spec.target, **kwargs)
    return ReservationLedger.from_connection_factory(lambda: _pg_connect(spec), POSTGRESQL_DIALECT, **kwargs)


def _world(spec: ProviderBackendSpec, recorder: _Recorder, **kwargs: Any) -> Any:
    world = build_world(spec, **kwargs)
    ledger = _open(spec, tx_event_recorder=recorder)
    world.ledger = world.service._ledger = world.executor._ledger = ledger
    return world


def _run(world: Any, loc: Any) -> Any:
    return execute_live_call(
        executor=world.executor, bundle=world.bundle, call_side=world.call_side,
        reservation_locator=loc, inventory_port=world.inventory(),
    )


def _enter(ledger: ReservationLedger, qid: str = "q-ev", **kwargs: Any) -> Any:
    return ledger.enter_restoration_quarantine(
        quarantine_id=qid, restored_point_us=T_RES - 10_000_000, lost_window_end_us=T_RES - 5_000_000, **kwargs,
    )


def _lift(ledger: ReservationLedger, qid: str = "q-ev") -> Any:
    recon = _make_reconciliation(quarantine_id=qid, restored_point_us=T_RES - 10_000_000, lost_window_end_us=T_RES - 5_000_000)
    return ledger.lift_restoration_quarantine(
        quarantine_id=qid, reconciliation=recon, verifier=_BoolVerifier(), authenticated_clock_us=T_RES,
    )


def test_happy_path_records_each_transition_once_with_authenticated_instants(backend_spec: ProviderBackendSpec) -> None:
    recorder = _Recorder()
    world = _world(backend_spec, recorder)
    loc = world.reserve()
    _run(world, loc)
    ref, nonce = loc.content_digest, "nonce-0001"
    assert recorder.events == [
        ("provider", "reservation_created", ref, nonce, ts6(T_RES)),
        ("provider", "reservation_claimed", ref, nonce, ts6(T_RES)),
        ("provider", "reservation_dispatch_started", ref, nonce, ts6(T_RES)),
        ("provider", "reservation_response_received", ref, nonce, ts6(T_EXEC)),
        ("provider", "reservation_consumed", ref, nonce, ts6(T_FIN)),
    ]


def test_ambiguous_dispatch_records_in_doubt_at_the_second_check_instant(backend_spec: ProviderBackendSpec) -> None:
    recorder = _Recorder()
    world = _world(backend_spec, recorder, transport_mode="raise_on_fetch")
    loc = world.reserve()
    with pytest.raises(AmbiguousExternalEffectError):
        world.executor.fetch_observations(world.call_for(loc))
    assert recorder.types == [
        "reservation_created", "reservation_claimed", "reservation_dispatch_started", "reservation_in_doubt"]
    assert recorder.events[-1][4] == ts6(T_EXEC)


def test_recover_records_one_in_doubt_event_per_row_or_rolls_every_row_back(backend_spec: ProviderBackendSpec) -> None:
    keys = []
    for nonce in ("nonce-a", "nonce-b"):
        world = build_world(backend_spec, nonce=nonce)
        keys.append(world.ledger.get(world.reserve()).key)
    failing = _open(backend_spec, tx_event_recorder=_Recorder(fail_on="reservation_in_doubt"))
    with pytest.raises(TxEventRecorderError):
        failing.recover(include_unclaimed=True)
    assert {failing.get_by_key(k).state for k in keys} == {"reserved"}
    recorder = _Recorder()
    recovered = _open(backend_spec, tx_event_recorder=recorder).recover(include_unclaimed=True)
    assert set(recovered) == set(keys)
    assert recorder.types == ["reservation_in_doubt"] * 2
    assert {e[3] for e in recorder.events} == {"nonce-a", "nonce-b"}


def test_recorder_failure_rolls_back_reserve(backend_spec: ProviderBackendSpec) -> None:
    world = _world(backend_spec, _Recorder(fail_on="reservation_created"))
    with pytest.raises(TxEventRecorderError, match="tx_event_recorder_failed") as exc:
        world.reserve()
    assert "hunter2" not in str(exc.value) and exc.value.__cause__ is None
    assert exec_raw(backend_spec, "SELECT count(*) FROM reservation") == [(0,)]


def test_recorder_failure_on_dispatch_intent_never_reaches_transport(backend_spec: ProviderBackendSpec) -> None:
    recorder = _Recorder(fail_on="reservation_dispatch_started")
    world = _world(backend_spec, recorder)
    loc = world.reserve()
    with pytest.raises(Exception, match="pre_dispatch_unexpected_error"):
        world.executor.fetch_observations(world.call_for(loc))
    row = world.ledger.get(loc)
    assert (row.state, row.phase) == ("in_doubt", PHASE_CLAIMED)  # phase 2 never committed
    assert recorder.types == ["reservation_created", "reservation_claimed", "reservation_in_doubt"]
    assert (world.transport.builds, world.transport.fetches) == (0, 0)


def test_recorder_failure_rolls_back_the_claim(backend_spec: ProviderBackendSpec) -> None:
    recorder = _Recorder(fail_on="reservation_claimed")
    world = _world(backend_spec, recorder)
    loc = world.reserve()
    with pytest.raises(TxEventRecorderError):
        world.executor.fetch_observations(world.call_for(loc))
    row = world.ledger.get(loc)
    assert (row.state, row.phase) == ("reserved", PHASE_RESERVED) and recorder.types == ["reservation_created"]
    assert (world.transport.builds, world.transport.fetches) == (0, 0)


def test_recorder_failure_on_the_response_leaves_one_dispatch_in_doubt(backend_spec: ProviderBackendSpec) -> None:
    recorder = _Recorder(fail_on="reservation_response_received")
    world = _world(backend_spec, recorder)
    loc = world.reserve()
    with pytest.raises(TxEventRecorderError):
        world.executor.fetch_observations(world.call_for(loc))
    row = world.ledger.get(loc)
    assert (row.state, row.phase) == ("in_doubt", PHASE_DISPATCH_STARTED)  # phase 3 never committed
    assert recorder.types == [
        "reservation_created", "reservation_claimed", "reservation_dispatch_started", "reservation_in_doubt"]
    assert (world.transport.builds, world.transport.fetches) == (1, 1)


_AFTER_CREATE = ("reservation_claimed", "reservation_dispatch_started", "reservation_response_received")


@pytest.mark.parametrize("backend_spec", ["postgresql"], indirect=True)
@pytest.mark.parametrize("event", ["reservation_created", *_AFTER_CREATE, "reservation_consumed"])
def test_swallowed_sql_error_is_never_a_committed_transition(backend_spec: ProviderBackendSpec, event: str) -> None:
    """PostgreSQL 18 answers ROLLBACK, without an error, to the COMMIT of an aborted transaction."""
    seen: list[str] = []

    def swallowing(cur: Any, kind: str, name: str, *rest: Any) -> None:
        if name == event:
            try:
                cur.execute("SELECT 1 / 0")
            except Exception:  # noqa: BLE001 - the defect under test
                return
        seen.append(name)

    world = _world(backend_spec, swallowing)  # type: ignore[arg-type]
    if event == "reservation_created":
        with pytest.raises(LedgerIntegrityError, match="commit_not_confirmed"):
            world.reserve()
        assert exec_raw(backend_spec, "SELECT count(*) FROM reservation") == [(0,)]
        return
    loc = world.reserve()
    with pytest.raises(Exception, match="commit_not_confirmed|pre_dispatch_unexpected_error|finalization_failed"):
        _run(world, loc)
    dispatched = event not in ("reservation_claimed", "reservation_dispatch_started")
    assert (world.transport.builds, world.transport.fetches) == ((1, 1) if dispatched else (0, 0))
    assert world.ledger.get(loc).state == ("reserved" if event == "reservation_claimed" else "in_doubt")
    assert exec_raw(backend_spec, "SELECT count(*) FROM consumption") == [(0,)] and event not in seen


def test_recorder_failure_rolls_back_consumption_and_in_doubt(backend_spec: ProviderBackendSpec) -> None:
    recorder = _Recorder(fail_on="reservation_consumed")
    world = _world(backend_spec, recorder)
    loc = world.reserve()
    with pytest.raises(Exception, match="finalization_failed"):
        _run(world, loc)
    row = world.ledger.get(loc)
    assert row.state == "in_doubt"
    assert exec_raw(backend_spec, "SELECT count(*) FROM consumption") == [(0,)]
    assert recorder.types[-1] == "reservation_in_doubt"

    other = _world(backend_spec, _Recorder(fail_on="reservation_in_doubt"), nonce="nonce-0002")
    key = other.ledger.get(other.reserve()).key
    with pytest.raises(TxEventRecorderError):
        other.ledger.mark_in_doubt(key, reason="ambiguous_external_effect", failure_code="x", phases=(0,))
    assert other.ledger.get_by_key(key).state == "reserved"


def test_quarantine_events_and_rollback(backend_spec: ProviderBackendSpec) -> None:
    with pytest.raises(TxEventRecorderError):
        _enter(_open(backend_spec, tx_event_recorder=_Recorder(fail_on="quarantine_entered")),
               export_diff_nonces=(("nonce-lost", None),))
    recorder = _Recorder()
    ledger = _open(backend_spec, tx_event_recorder=recorder)
    status = ledger.quarantine_status()
    assert status.active is None and status.quarantined_nonce_count == 0
    _enter(ledger)
    with pytest.raises(TxEventRecorderError):
        _lift(_open(backend_spec, tx_event_recorder=_Recorder(fail_on="quarantine_lifted")))
    assert ledger.quarantine_status().active is not None
    _lift(ledger)
    assert recorder.events == [
        ("quarantine", "quarantine_entered", "q-ev", None, ts6(T_RES - 5_000_000)),
        ("quarantine", "quarantine_lifted", "q-ev", None, ts6(T_RES)),
    ]


def test_quarantine_entered_prefers_the_authenticated_clock(backend_spec: ProviderBackendSpec) -> None:
    recorder = _Recorder()
    _enter(_open(backend_spec, tx_event_recorder=recorder), authenticated_clock_us=T_RES)
    assert recorder.events[0][4] == ts6(T_RES)


_BAD_REFS = ("", "a b", "a\x00b", "a\x1fb", "a\x7fb", "a\x9fb", "a\ud800b", "q:token=demo", "PASSWORD=x", "postgres://h")


def test_reference_grammar_is_exactly_the_one_of_the_event_log() -> None:
    for ref in _BAD_REFS:
        assert not is_recordable_ref(ref), ascii(ref)
        with pytest.raises(ClosedValidationError):
            _validate_ref(ref, field_name="entity_ref")
    for ref in ("q-1", "quarentena:a\u00e7\u00e3o", "\U0001f600", "token:demo"):
        assert is_recordable_ref(ref) and quarantine_event_ref(ref) == _validate_ref(ref, field_name="entity_ref") == ref
    with pytest.raises(ClosedValidationError, match="lone surrogate"):
        quarantine_event_ref("a\ud800b")


def test_unrecordable_new_quarantine_is_rejected_before_any_lock_and_a_legacy_one_can_be_lifted(
    backend_spec: ProviderBackendSpec,
) -> None:
    qid = "q:token=demo"
    recorder = _Recorder()
    bound = _open(backend_spec, tx_event_recorder=recorder)
    with bound.shared_lease():  # an executor is active: reaching the exclusive lock would raise another error
        with pytest.raises(ClosedValidationError, match="cannot be recorded") as exc:
            _enter(bound, qid)
        assert not isinstance(exc.value, RecoveryBlockedError) and qid not in str(exc.value)
    assert bound.quarantine_status().active is None and recorder.events == []
    _enter(_open(backend_spec), qid)  # entered before the recorder was enabled
    _lift(bound, qid)
    status = bound.quarantine_status()
    assert status.active is None and [q.quarantine_id for q in status.lifted] == [qid]
    ref = "quarantine_ref:sha256:" + hashlib.sha256(qid.encode()).hexdigest()
    assert recorder.events == [("quarantine", "quarantine_lifted", ref, None, ts6(T_RES))]
    _validate_ref(ref, field_name="entity_ref")


def test_rejected_transitions_record_nothing(backend_spec: ProviderBackendSpec) -> None:
    recorder = _Recorder()
    world = _world(backend_spec, recorder)
    row = world.ledger.get(world.reserve())
    with pytest.raises(ReservationConflictError):
        world.ledger.reserve(record=row.record, authorization=row.authorization, facts=row.facts)
    with pytest.raises(LedgerTransitionError):
        world.ledger.mark_dispatch_started(row.key)
    assert recorder.types == ["reservation_created"]


def test_closed_recorder_errors_pass_through_and_unique_violations_are_not_conflicts(tmp_path: Any) -> None:
    class Unique(Exception):
        sqlstate = "23505"

    for error, expected in ((ClosedValidationError("closed"), "closed"), (Unique(_SECRET), "recorder_failed")):
        spec = ProviderBackendSpec("sqlite", str(tmp_path / f"{expected}.db"))
        world = _world(spec, _Recorder("reservation_created", error))
        with pytest.raises(ClosedValidationError, match=expected) as exc:
            world.reserve()
        assert not isinstance(exc.value, ReservationConflictError) and "hunter2" not in str(exc.value)


@pytest.mark.parametrize("name", ["tx_event_recorder", "retryable_failure_observer"])
def test_hooks_must_be_callable(tmp_path: Any, name: str) -> None:
    with pytest.raises(ClosedValidationError, match=name):
        ReservationLedger(tmp_path / "x.db", **{name: "not-callable"})


def test_utc_from_micros_matches_the_calendar_and_rejects_bad_input() -> None:
    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    samples = [0, 1, 951_782_399_999_999, 951_782_400_000_000, 1_709_164_800_000_000, 4_107_542_399_999_999,
               T_RES, MAX_JCS_SAFE_INT, *range(0, MAX_JCS_SAFE_INT, MAX_JCS_SAFE_INT // 997)]
    for micros in samples:
        text = utc_from_micros(micros)
        dt = epoch + timedelta(microseconds=micros)
        assert text == dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond:06d}Z"
        assert parse_timestamp_utc_micros(text) == micros
    for bad in (-1, True, 1.0, MAX_JCS_SAFE_INT + 1):
        with pytest.raises(ClosedValidationError):
            utc_from_micros(bad)  # type: ignore[arg-type]


# ------------------------------------------------------------------ 40001 / 40P01 without a server


class _PgAbort(Exception):
    def __init__(self, state: str) -> None:
        super().__init__(f"{_SECRET} DETAIL: process 42 waits")
        self.sqlstate = state


class _FakePg:
    """Autocommit connection whose statement containing ``fail_at`` raises ``error``; logs every statement.

    ``COMMIT`` is answered with ``commit_tag``, as ``cursor.statusmessage`` does in the real driver.
    """

    autocommit = True

    def __init__(
        self, log: list[str], fail_at: str | None, error: BaseException | None, commit_tag: Any = "COMMIT",
    ) -> None:
        self._log, self._fail_at, self._error = log, fail_at, error
        self._commit_tag, self.statusmessage = commit_tag, None
        self.description = None
        self.rowcount = 1

    def cursor(self) -> _FakePg:
        return self

    def execute(self, sql: str, params: Any = ()) -> None:
        self._log.append(sql)
        if self._fail_at is not None and self._fail_at in sql.replace("READ COMMITTED", ""):
            raise self._error
        self.statusmessage = self._commit_tag if sql == "COMMIT" else sql.split()[0]

    def fetchone(self) -> None:
        return None

    def fetchall(self) -> list[Any]:
        return []

    def close(self) -> None:
        pass


def _fake_ledger(
    monkeypatch: pytest.MonkeyPatch, fail_at: str | None, error: BaseException | None, observer: Any,
    commit_tag: Any = "COMMIT",
) -> tuple[ReservationLedger, list[str]]:
    log: list[str] = []
    monkeypatch.setattr(ledger_module, "verify_pg_schema", lambda connect: "prov")
    ledger = ReservationLedger.from_connection_factory(
        lambda: _FakePg(log, fail_at, error, commit_tag), retryable_failure_observer=observer)
    return ledger, log


_IN_DOUBT = {"reason": "ambiguous_external_effect", "failure_code": "x", "phases": (2,)}


@pytest.mark.parametrize("tag", ["ROLLBACK", "", None, 1, "COMMIT PREPARED"])
def test_commit_answered_with_anything_but_commit_is_never_a_success(monkeypatch: pytest.MonkeyPatch, tag: Any) -> None:
    ledger, log = _fake_ledger(monkeypatch, None, None, None, tag)
    for action in (lambda: ledger.mark_in_doubt(_KEY, **_IN_DOUBT), lambda: ledger.get_by_key(_KEY)):
        with pytest.raises(LedgerIntegrityError, match="^reservation_ledger: commit_not_confirmed$"):
            action()
        assert log[-2:] == ["COMMIT", "ROLLBACK"]


def test_commit_tag_is_normalized() -> None:
    pg_commit(_FakePg([], None, None, " commit "))


def test_unconfirmed_dispatch_mark_never_reaches_transport(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    world = build_world(tmp_path / "unconfirmed.db")
    loc = world.reserve()
    fake, _ = _fake_ledger(monkeypatch, None, None, None, "ROLLBACK")
    monkeypatch.setattr(world.ledger, "mark_dispatch_started", fake.mark_dispatch_started)
    with pytest.raises(Exception, match="pre_dispatch_unexpected_error"):
        world.executor.fetch_observations(world.call_for(loc))
    assert (world.transport.builds, world.transport.fetches) == (0, 0)
    assert world.ledger.get(loc).state == "in_doubt"


@pytest.mark.parametrize("state", ["40001", "40P01"])
@pytest.mark.parametrize("fail_at", ["UPDATE reservation", "COMMIT"])
def test_retryable_abort_is_observed_after_rollback_redacted_and_never_retried(
    monkeypatch: pytest.MonkeyPatch, state: str, fail_at: str,
) -> None:
    seen: list[tuple[str, str]] = []
    log: list[str] = []

    def observer(kind: str, sqlstate: str) -> None:
        assert log[-1] == "ROLLBACK"
        seen.append((kind, sqlstate))
        raise RuntimeError("sink down")  # telemetry failure must not replace the root failure

    ledger, log = _fake_ledger(monkeypatch, fail_at, _PgAbort(state), observer)
    with pytest.raises(LedgerIntegrityError, match="^reservation_ledger: storage_unavailable$") as exc:
        ledger.mark_in_doubt(_KEY, **_IN_DOUBT)
    assert exc.value.__cause__ is None and "hunter2" not in repr(exc.value)
    assert seen == [("provider", state)]
    assert sum("UPDATE reservation" in q for q in log) == 1 and sum(q.startswith("BEGIN") for q in log) == 1


def test_retryable_abort_is_observed_on_reads_and_lease_and_other_states_are_not(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[str, str]] = []
    ledger, _ = _fake_ledger(monkeypatch, "FROM reservation", _PgAbort("40001"), lambda *a: seen.append(a))
    with pytest.raises(LedgerIntegrityError, match="storage_unavailable"):
        ledger.get_by_key(_KEY)
    ledger, _ = _fake_ledger(monkeypatch, "pg_advisory_lock_shared", _PgAbort("40P01"), lambda *a: seen.append(a))
    with pytest.raises(LedgerIntegrityError, match="storage_unavailable"), ledger.shared_lease():
        pytest.fail("lease must not be granted")
    assert seen == [("provider", "40001"), ("provider", "40P01")]
    for other in ("55P03", "57014", "08006", "23505"):
        ledger, _ = _fake_ledger(monkeypatch, "UPDATE reservation", _PgAbort(other), lambda *a: seen.append(a))
        with pytest.raises(ClosedValidationError):
            ledger.mark_in_doubt(_KEY, **_IN_DOUBT)
    assert len(seen) == 2


def test_retryable_abort_after_dispatch_does_not_repeat_the_external_effect(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A deadlock while recording the response leaves one dispatch and a terminal ``in_doubt`` row."""
    seen: list[tuple[str, str]] = []
    world = build_world(tmp_path / "effect.db")
    loc = world.reserve()
    real_cas = world.ledger._cas

    def cas(name: str, *args: Any, **kwargs: Any) -> None:
        if name == "response_received":
            fake, _ = _fake_ledger(monkeypatch, "UPDATE reservation", _PgAbort("40P01"), lambda *a: seen.append(a))
            fake._cas(name, *args)
        real_cas(name, *args, **kwargs)

    monkeypatch.setattr(world.ledger, "_cas", cas)
    with pytest.raises(LedgerIntegrityError, match="storage_unavailable"):
        world.executor.fetch_observations(world.call_for(loc))
    assert seen == [("provider", "40P01")]
    assert (world.transport.builds, world.transport.fetches) == (1, 1)
    assert world.ledger.get(loc).state == "in_doubt"
    with pytest.raises(Exception, match="reservation_terminal"):
        world.executor.fetch_observations(world.call_for(loc))
    assert (world.transport.builds, world.transport.fetches) == (1, 1)


def test_open_ledger_helper_default_has_no_hooks(backend_spec: ProviderBackendSpec) -> None:
    world = build_world(backend_spec, clocks=(make_clock(T_RES), make_clock(T_EXEC), make_clock(T_FIN)))
    _run(world, world.reserve())
    assert open_ledger(backend_spec).recover(include_unclaimed=True) == ()
