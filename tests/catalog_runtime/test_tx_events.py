"""Catalog events share tx2 / the pin transaction; ``40001``/``40P01`` aborts are counted, never retried."""
from __future__ import annotations

import hashlib
import multiprocessing
import pickle
from typing import Any

import pytest

from smart_ads.contracts.scalars import ClosedValidationError
from tests.catalog_runtime._support import (
    CRASH_EXIT_CODE, BackendSpec, build_ledger, cut_kwargs, make_service,
)
from tests.catalog_runtime.conftest import DurableEnv
from tools.catalog_runtime import (
    NOT_INSTALLED, POSTGRESQL_DIALECT, AmbiguousCutPending, CatalogLedger, DurableCatalogTransactionService,
    EventRecorderFailed, LedgerError, LedgerNotInstalled, LedgerTamperError, PublicationPending, PublicationState,
    TransactionAborted, build_durable_catalog_service,
)
from tools.catalog_runtime.ledger import PublicationRow, cut_event_ref, is_recordable_ref
from tools.runtime_ops.ledger_events import _validate_ref

_SECRET = "postgresql://svc:hunter2@db.internal/prod"
_CREATED_AT = "2026-11-11T03:10:00Z"
_COMMITTED = ("catalog", "catalog_cut_committed", "cut:ev", None, "2026-11-11T03:07:00Z")
_PINNED = ("catalog", "catalog_publication_pinned", "cut:ev", None, _CREATED_AT)
_PUBLISHED = ("catalog", "catalog_snapshot_published", "cut:ev", None, _CREATED_AT)


class _Recorder:
    """Keeps every call; ``error`` fails each one, or only the ``fail_on`` event when it is set."""

    def __init__(self) -> None:
        self.events: list[tuple[Any, ...]] = []
        self.error: BaseException | None = None
        self.fail_on: str | None = None

    def __call__(self, cur: Any, kind: str, event: str, ref: str, nonce: str | None, at: str) -> None:
        cur.execute("SELECT 1")
        assert cur.fetchone()[0] == 1
        if self.error is not None and self.fail_on in (None, event):
            raise self.error
        self.events.append((kind, event, ref, nonce, at))


def _service(env: DurableEnv, recorder: Any, **ledger_kwargs: Any) -> DurableCatalogTransactionService:
    base = build_ledger(env.spec)
    ledger = CatalogLedger(base.raw_connection, base.dialect, **ledger_kwargs)
    return DurableCatalogTransactionService(
        ledger, env.world.store, env.world.epoch0_loc, parquet_codec=env.codec, tx_event_recorder=recorder)


def _publish(service: DurableCatalogTransactionService) -> Any:
    return service.publish_dataset_snapshot(cut_id="cut:ev", snapshot_id="snapshot:ev", created_at=_CREATED_AT)


def test_cut_and_publication_record_exactly_once_and_idempotent_retries_record_nothing(env: DurableEnv) -> None:
    recorder = _Recorder()
    service = _service(env, recorder)
    args = cut_kwargs(env.genesis_args("ev"))
    first = service.commit_partition_cut(**args)
    assert service.commit_partition_cut(**args) == first
    published = _publish(service)
    assert _publish(service) == published and service.resume_dataset_snapshot(cut_id="cut:ev") == published
    assert recorder.events == [_COMMITTED, _PINNED, _PUBLISHED]


def test_recorder_failure_rolls_back_the_whole_cut_and_the_identical_retry_completes(env: DurableEnv) -> None:
    recorder = _Recorder()
    recorder.error = RuntimeError(_SECRET)
    service = _service(env, recorder)
    args = cut_kwargs(env.genesis_args("ev"))
    with pytest.raises(AmbiguousCutPending) as exc:
        service.commit_partition_cut(**args)
    assert "hunter2" not in str(exc.value) and "event recorder failed (RuntimeError)" in str(exc.value)
    report = service.reconcile()
    assert (report.status, report.head_epoch, report.committed_cuts) == ("intent_pending", 0, 0)
    assert build_ledger(env.spec).snapshot(service.cell_ref)[2] == {}  # genesis not consumed
    recorder.error = None
    service.commit_partition_cut(**args)
    assert service.reconcile().status == "clean" and recorder.events == [_COMMITTED]


def test_recorder_failure_rolls_back_the_publication_pin(env: DurableEnv) -> None:
    recorder = _Recorder()
    service = _service(env, recorder)
    service.commit_partition_cut(**cut_kwargs(env.genesis_args("ev")))
    recorder.error = RuntimeError(_SECRET)
    with pytest.raises(EventRecorderFailed) as exc:
        _publish(service)
    assert "hunter2" not in str(exc.value)
    assert service.observe_publication(cut_id="cut:ev").state is PublicationState.NOT_PINNED
    recorder.error = None
    _publish(service)
    assert recorder.events == [_COMMITTED, _PINNED, _PUBLISHED]


def _confirmed(env: DurableEnv) -> list[tuple[Any, ...]]:
    with build_ledger(env.spec).transaction(write=False) as tx:
        return tx.query("SELECT cut_id, object_confirmed FROM catalog_snapshot_publication")


def _crash_after_pin(spec: BackendSpec, root: Any, genesis: str) -> None:
    _publish(make_service(spec, root, genesis, fault_point="after_publication_pin"))


def test_crash_after_the_pin_records_only_the_pin_and_resume_records_the_publication_once(env: DurableEnv) -> None:
    class Crash(BaseException):
        pass

    def hook(point: str) -> None:
        if point == "after_publication_pin":
            raise Crash

    recorder = _Recorder()
    service = _service(env, recorder)
    service.commit_partition_cut(**cut_kwargs(env.genesis_args("ev")))
    service._fault = hook
    with pytest.raises(Crash):
        _publish(service)
    assert recorder.events == [_COMMITTED, _PINNED] and _confirmed(env) == [("cut:ev", 0)]
    assert service.observe_publication(cut_id="cut:ev").state is PublicationState.PINNED_OBJECT_ABSENT
    restarted = _service(env, recorder)
    for _ in range(2):
        restarted.resume_dataset_snapshot(cut_id="cut:ev")
    _publish(restarted)
    assert recorder.events == [_COMMITTED, _PINNED, _PUBLISHED] and _confirmed(env) == [("cut:ev", 1)]


def test_killed_process_after_the_pin_leaves_the_object_unconfirmed(env: DurableEnv) -> None:
    env.service().commit_partition_cut(**cut_kwargs(env.genesis_args("ev")))
    process = multiprocessing.get_context("spawn").Process(
        target=_crash_after_pin, args=(env.spec, env.store_root, env.initial_digest))
    process.start()
    process.join(timeout=60)
    assert process.exitcode == CRASH_EXIT_CODE and _confirmed(env) == [("cut:ev", 0)]
    recorder = _Recorder()
    _service(env, recorder).resume_dataset_snapshot(cut_id="cut:ev")
    assert recorder.events == [_PUBLISHED] and _confirmed(env) == [("cut:ev", 1)]


def test_failed_confirmation_keeps_the_object_and_resume_records_it_once(
    env: DurableEnv, monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _Recorder()
    service = _service(env, recorder)
    service.commit_partition_cut(**cut_kwargs(env.genesis_args("ev")))
    recorder.error, recorder.fail_on = RuntimeError(_SECRET), "catalog_snapshot_published"
    with pytest.raises(EventRecorderFailed):
        _publish(service)
    assert service.observe_publication(cut_id="cut:ev").state is PublicationState.PUBLISHED_VERIFIED
    assert recorder.events == [_COMMITTED, _PINNED] and _confirmed(env) == [("cut:ev", 0)]
    recorder.error = None
    with monkeypatch.context() as patch:
        patch.setattr(CatalogLedger, "confirm_publication", lambda *a: (_ for _ in ()).throw(OSError(_SECRET)))
        with pytest.raises(PublicationPending, match="confirmation unconfirmed") as exc:
            service.resume_dataset_snapshot(cut_id="cut:ev")
    assert (exc.value.cut_id, exc.value.stage) == ("cut:ev", "object") and "hunter2" not in str(exc.value)
    service.resume_dataset_snapshot(cut_id="cut:ev")
    assert recorder.events == [_COMMITTED, _PINNED, _PUBLISHED]


def test_confirmation_requires_the_exact_pinned_request(env: DurableEnv) -> None:
    recorder = _Recorder()
    service = _service(env, recorder)
    service.commit_partition_cut(**cut_kwargs(env.genesis_args("ev")))
    with pytest.raises(LedgerTamperError, match="changed before its confirmation"):
        service._ledger.confirm_publication("cut:ev", PublicationRow("{}", "sha256:" + "0" * 64))  # never pinned
    service._fault = lambda point: (_ for _ in ()).throw(RuntimeError(point))
    with pytest.raises(RuntimeError, match="after_publication_pin"):
        _publish(service)
    with pytest.raises(LedgerTamperError, match="changed before its confirmation"):
        service._ledger.confirm_publication("cut:ev", PublicationRow("{}", "sha256:" + "0" * 64))
    assert recorder.events == [_COMMITTED, _PINNED] and _confirmed(env) == [("cut:ev", 0)]


_BAD_REFS = ("", "a b", "a\tb", "a\u00a0b", "a\x00b", "a\x1fb", "a\x7fb", "a\x9fb", "a\ud800b", "a\udfffb",
             "cut:token=demo", "cut:PASSWORD=x", "secret=1", "postgres://h", "PostgreSQL://h")
_GOOD_REFS = ("cut:ev", "q-1", "corte:a\u00e7\u00e3o", "\U0001f600", "a\u00a1b", "sha256:" + "1" * 64, "token:demo")


def test_reference_grammar_is_exactly_the_one_of_the_event_log() -> None:
    for ref in _BAD_REFS:
        assert not is_recordable_ref(ref), ascii(ref)
        with pytest.raises(ClosedValidationError):
            _validate_ref(ref, field_name="entity_ref")
    for ref in _GOOD_REFS:
        assert is_recordable_ref(ref) and cut_event_ref(ref) == _validate_ref(ref, field_name="entity_ref") == ref


def test_legacy_reference_is_deterministic_recordable_and_rejects_only_lone_surrogates() -> None:
    legacy = [ref for ref in _BAD_REFS if not any(0xD800 <= ord(ch) <= 0xDFFF for ch in ref)]
    mapped = [cut_event_ref(ref) for ref in legacy]
    assert mapped == ["cut_ref:sha256:" + hashlib.sha256(ref.encode()).hexdigest() for ref in legacy]
    assert len(set(mapped)) == len(legacy) and all(is_recordable_ref(ref) for ref in mapped)
    with pytest.raises(LedgerError, match="lone surrogate"):
        cut_event_ref("a\ud800b")


@pytest.mark.parametrize("cut_id", ["cut:with space", "cut:token=demo"])
def test_legacy_cut_and_intent_complete_after_the_recorder_is_enabled(env: DurableEnv, cut_id: str) -> None:
    args = {**cut_kwargs(env.genesis_args("ev")), "cut_id": cut_id}

    def fail(point: str) -> None:
        if point == "before_tx2":
            raise OSError("crash")

    with pytest.raises(AmbiguousCutPending):
        env.service(hook=fail).commit_partition_cut(**args)  # intent pinned without a recorder
    recorder = _Recorder()
    service = _service(env, recorder)
    service.commit_partition_cut(**args)
    service.publish_dataset_snapshot(cut_id=cut_id, snapshot_id="snapshot:ev", created_at=_CREATED_AT)
    ref = "cut_ref:sha256:" + hashlib.sha256(cut_id.encode()).hexdigest()
    assert [(e[1], e[2]) for e in recorder.events] == [
        ("catalog_cut_committed", ref), ("catalog_publication_pinned", ref), ("catalog_snapshot_published", ref)]
    assert service.reconcile().status == "clean"


@pytest.mark.parametrize("tag", ["with space", "token=demo"])
def test_unrecordable_cut_id_is_rejected_before_any_intent_only_with_a_recorder(env: DurableEnv, tag: str) -> None:
    args = cut_kwargs(env.genesis_args(tag))
    with pytest.raises(LedgerError, match="whitespace") as exc:
        _service(env, _Recorder()).commit_partition_cut(**args)
    assert tag not in str(exc.value)
    assert build_ledger(env.spec).read_cut(args["cut_id"]) is None
    env.service().commit_partition_cut(**args)  # default behaviour is unchanged


def test_recorder_wiring_is_validated(env: DurableEnv) -> None:
    base = build_ledger(env.spec)
    one, two = _Recorder(), _Recorder()
    bound = CatalogLedger(base.raw_connection, base.dialect, tx_event_recorder=one)
    assert bound.with_event_recorder(one).dialect == base.dialect
    with pytest.raises(ClosedValidationError, match="different recorder"):
        bound.with_event_recorder(two)
    for name in ("tx_event_recorder", "retryable_failure_observer"):
        with pytest.raises(ClosedValidationError, match=name):
            CatalogLedger(base.raw_connection, base.dialect, **{name: "no"})
    built = build_durable_catalog_service(
        ledger=base, store=env.world.store, initial_catalog_locator=env.world.epoch0_loc,
        parquet_codec=env.codec, tx_event_recorder=one)
    assert built is not NOT_INSTALLED
    built.commit_partition_cut(**cut_kwargs(env.genesis_args("ev")))
    assert one.events == [_COMMITTED] and base._recorder is None  # the caller's ledger is not mutated


# ------------------------------------------------------------------ 40001 / 40P01


class _PgAbort(Exception):
    def __init__(self, state: str, attr: str = "sqlstate") -> None:
        super().__init__(f"{_SECRET} DETAIL: process 42 waits")
        setattr(self, attr, state)


class _FakePg:
    """Answers ``commit_tag`` to ``COMMIT``, as ``cursor.statusmessage`` does in the real driver."""

    def __init__(
        self, log: list[str], fail_at: str | None, error: BaseException | None, commit_tag: Any = "COMMIT",
    ) -> None:
        self._log, self._fail_at, self._error, self.rowcount = log, fail_at, error, 1
        self._commit_tag, self.statusmessage = commit_tag, None

    def cursor(self) -> _FakePg:
        return self

    def execute(self, sql: str, params: Any = ()) -> None:
        self._log.append(sql)
        if self._fail_at is not None and self._fail_at in sql.replace("READ COMMITTED", ""):
            raise self._error
        self.statusmessage = self._commit_tag if sql == "COMMIT" else sql.split()[0]

    def fetchall(self) -> list[Any]:
        return []

    def close(self) -> None:
        pass


@pytest.mark.parametrize("attr", ["sqlstate", "pgcode"])
@pytest.mark.parametrize("state", ["40001", "40P01"])
@pytest.mark.parametrize("fail_at", ["UPDATE catalog_cut", "COMMIT"])
def test_retryable_abort_is_observed_after_rollback_redacted_and_never_retried(
    attr: str, state: str, fail_at: str,
) -> None:
    log: list[str] = []
    seen: list[tuple[str, str]] = []

    def observer(kind: str, sqlstate: str) -> None:
        assert log[-1] == "ROLLBACK"
        seen.append((kind, sqlstate))
        raise RuntimeError("sink down")

    ledger = CatalogLedger(
        lambda: _FakePg(log, fail_at, _PgAbort(state, attr)), POSTGRESQL_DIALECT, retryable_failure_observer=observer)
    with pytest.raises(TransactionAborted, match=state) as exc, ledger.transaction(write=True) as tx:
        tx.mark_abandoned("cut:x")
    assert "hunter2" not in repr(exc.value) and exc.value.__cause__ is None and exc.value.sqlstate == state
    assert seen == [("catalog", state)] and sum(q.startswith("BEGIN") for q in log) == 1
    copied = pickle.loads(pickle.dumps(exc.value))
    assert (type(copied), copied.sqlstate, str(copied)) == (TransactionAborted, state, str(exc.value))


def test_other_driver_errors_are_not_counted_as_retryable() -> None:
    seen: list[Any] = []
    error = _PgAbort("55P03")
    ledger = CatalogLedger(
        lambda: _FakePg([], "UPDATE catalog_cut", error), POSTGRESQL_DIALECT,
        retryable_failure_observer=lambda *a: seen.append(a))
    with pytest.raises(_PgAbort), ledger.transaction(write=True) as tx:
        tx.mark_abandoned("cut:x")
    assert seen == []


def test_aborted_tx2_stays_pending_without_an_automatic_retry(env: DurableEnv) -> None:
    """The recorder is the last statement of tx2, so its deadlock aborts the cut after the objects were written."""
    calls: list[str] = []
    seen: list[tuple[str, str]] = []

    def deadlocked(cur: Any, kind: str, event: str, *rest: Any) -> None:
        calls.append(event)
        raise _PgAbort("40P01")

    service = _service(env, deadlocked, retryable_failure_observer=lambda *a: seen.append(a))
    args = cut_kwargs(env.genesis_args("ev"))
    with pytest.raises(AmbiguousCutPending, match="TransactionAborted") as exc:
        service.commit_partition_cut(**args)
    assert "hunter2" not in str(exc.value)
    assert calls == ["catalog_cut_committed"] and seen == [("catalog", "40P01")]
    assert service.reconcile().status == "intent_pending"
    env.service().commit_partition_cut(**args)
    assert env.service().reconcile().status == "clean"


@pytest.mark.parametrize("tag", ["ROLLBACK", "", None, 1, "COMMIT PREPARED"])
def test_commit_answered_with_anything_but_commit_is_never_a_success(tag: Any) -> None:
    log: list[str] = []
    ledger = CatalogLedger(lambda: _FakePg(log, None, None, tag), POSTGRESQL_DIALECT)
    for write in (True, False):
        with pytest.raises(LedgerError, match="COMMIT was not confirmed"), ledger.transaction(write=write) as tx:
            tx.query("SELECT 1")
        assert log[-2:] == ["COMMIT", "ROLLBACK"]


def test_commit_tag_is_normalized() -> None:
    ledger = CatalogLedger(lambda: _FakePg([], None, None, " commit "), POSTGRESQL_DIALECT)
    with ledger.transaction(write=True) as tx:
        assert tx.mark_abandoned("cut:x")


@pytest.mark.parametrize("backend_spec", ["postgresql"], indirect=True)
@pytest.mark.parametrize("event", ["catalog_cut_committed", "catalog_publication_pinned", "catalog_snapshot_published"])
def test_swallowed_sql_error_aborts_the_transition_instead_of_reporting_success(env: DurableEnv, event: str) -> None:
    """PostgreSQL 18 answers ROLLBACK, without an error, to the COMMIT of an aborted transaction."""
    broken = [True]
    seen: list[str] = []

    def swallowing(cur: Any, kind: str, name: str, *rest: Any) -> None:
        if broken[0] and name == event:
            try:
                cur.execute("SELECT 1 / 0")
            except Exception:  # noqa: BLE001 - the defect under test
                return
        seen.append(name)

    service = _service(env, swallowing)
    args = cut_kwargs(env.genesis_args("ev"))
    with pytest.raises(LedgerError, match="COMMIT was not confirmed"):
        service.commit_partition_cut(**args)
        _publish(service)
    assert event not in seen
    if event == "catalog_cut_committed":
        assert service.reconcile().status == "intent_pending"
    else:
        assert _confirmed(env) == ([] if event == "catalog_publication_pinned" else [("cut:ev", 0)])
    broken[0] = False
    service.commit_partition_cut(**args)
    _publish(service)
    assert seen == ["catalog_cut_committed", "catalog_publication_pinned", "catalog_snapshot_published"]


@pytest.mark.parametrize("attr", ["sqlstate", "pgcode"])
@pytest.mark.parametrize("state", ["40001", "40P01"])
def test_aborted_publication_table_probe_is_counted_once_and_is_not_a_missing_schema(attr: str, state: str) -> None:
    seen: list[tuple[str, str]] = []
    ledger = CatalogLedger(
        lambda: _FakePg([], "FROM catalog_snapshot_publication", _PgAbort(state, attr)), POSTGRESQL_DIALECT,
        retryable_failure_observer=lambda *a: seen.append(a))
    with pytest.raises(TransactionAborted, match=state), ledger.transaction(write=False) as tx:
        tx.require_publication_table()
    assert seen == [("catalog", state)]


def test_other_publication_table_probe_failures_still_mean_not_installed() -> None:
    seen: list[Any] = []
    ledger = CatalogLedger(
        lambda: _FakePg([], "FROM catalog_snapshot_publication", _PgAbort("42P01")), POSTGRESQL_DIALECT,
        retryable_failure_observer=lambda *a: seen.append(a))
    with pytest.raises(LedgerNotInstalled, match="unavailable") as exc, ledger.transaction(write=False) as tx:
        tx.require_publication_table()
    assert seen == [] and "hunter2" not in str(exc.value)


def test_aborted_migration_is_counted_once_and_is_not_a_damaged_schema() -> None:
    seen: list[tuple[str, str]] = []
    ledger = CatalogLedger(
        lambda: _FakePg([], "CREATE TABLE catalog_cell", _PgAbort("40P01")), POSTGRESQL_DIALECT,
        retryable_failure_observer=lambda *a: seen.append(a))
    with pytest.raises(TransactionAborted):
        ledger.install_schema()
    assert seen == [("catalog", "40P01")]
