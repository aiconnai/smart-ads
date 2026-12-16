"""Unit tests (no PostgreSQL) for in-transaction events, the retryable observer, drill bounds, and new inventories."""
from __future__ import annotations

from dataclasses import replace
import json
from typing import Any

import pytest

from smart_ads.contracts.jcs import MAX_JCS_SAFE_INT
from smart_ads.contracts.scalars import ClosedValidationError
from tests.runtime_ops.test_table_digest_unit import _make_inventory
from tools.runtime_ops import (
    InMemoryRedactedSink, LedgerEventError, LedgerEventTxError, RedactionViolationError, RestoreDrillReport,
    RestoreVerificationError, append_ledger_event, append_ledger_event_in_tx, build_restore_drill_report,
    compute_ledger_event_digest, compute_schema_inventory, diff_external_export, export_ledger_events,
    make_in_tx_event_recorder, make_tx_retryable_failure_observer, verify_ledger_event_chain,
)
from tools.runtime_ops.restore_verify import _REQUIRED_RUNTIMES, MAX_RPO_SECONDS, MAX_RTO_MS
from tools.runtime_ops.table_digest import _RUNTIME_TABLE_SPECS

_SECRET = "postgresql://svc:hunter2@db.internal/prod"
_AT = "2026-12-15T00:00:00Z"
_EVENT = {
    "runtime_kind": "provider", "event_type": "reservation_created", "entity_ref": "sha256:" + "1" * 64,
    "recorded_at_utc": _AT,
}


class _DriverError(Exception):
    def __init__(self, state: str, attr: str = "sqlstate") -> None:
        super().__init__(f"{_SECRET} DETAIL: process 42 waits")
        setattr(self, attr, state)


class _Cursor:
    """Models the transaction-local probe setting, ``search_path`` and the event table of one PG transaction."""

    def __init__(
        self, *, in_tx: bool = True, fail_at: str | None = None, error: Exception | None = None, session_probe: str = "",
    ) -> None:
        self.in_tx, self.fail_at, self.error = in_tx, fail_at, error
        self.session_probe = session_probe  # value set on the session, visible whenever no transaction overrides it
        self.probes: list[str] = []
        self.log: list[str] = []
        self.search_path, self.schema = '"cat", public', "cat"
        self.events: list[tuple[Any, ...]] = []
        self.closed = 0
        self._probe = ""
        self._row: tuple[Any, ...] | None = None

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        self.log.append(sql)
        if self.fail_at is not None and self.fail_at in sql:
            raise self.error or _DriverError("XX000")
        self._row = None
        if "set_config('search_path'" in sql:
            self.search_path = params[0]
        elif "set_config(" in sql:
            self.probes.append(params[1])
            self._probe = params[1] if self.in_tx else self.session_probe
        elif "current_setting" in sql:
            self._row = (self._probe, self.search_path)
        elif "current_schema" in sql:
            self._row = (self.schema,)
        elif sql.startswith("SET LOCAL search_path"):
            self.search_path = "pg_catalog"
        elif sql.startswith("SELECT event_seq"):
            self._row = (self.events[-1][0], self.events[-1][7]) if self.events else None
        elif sql.startswith("INSERT INTO"):
            self.events.append(params)

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._row

    def close(self) -> None:
        self.closed += 1


class _Connection:
    """Like a psycopg connection: has ``execute`` but no ``fetchone``, so a cursor must be opened."""

    def __init__(self, cur: _Cursor) -> None:
        self.cur, self.opened = cur, 0

    def execute(self, *_args: Any) -> None:
        raise AssertionError("the connection itself must not be used")

    def cursor(self) -> _Cursor:
        self.opened += 1
        return self.cur

    def commit(self) -> None:
        raise AssertionError("commit is the caller's")

    rollback = close = commit


def test_in_tx_append_chains_on_a_borrowed_cursor_without_transaction_control() -> None:
    cur = _Cursor()
    first = append_ledger_event_in_tx(cur, **_EVENT, nonce="n-1")
    second = append_ledger_event_in_tx(cur, **_EVENT, schema_name="events")
    assert (first.event_seq, second.event_seq, second.prev_event_digest) == (1, 2, first.event_digest)
    assert verify_ledger_event_chain((first, second)) == second.event_digest
    assert first.event_digest == compute_ledger_event_digest(
        event_seq=1, nonce="n-1", prev_event_digest=None, **_EVENT)
    assert cur.closed == 0 and cur.search_path == '"cat", public'
    verbs = {q.split()[0].upper() for q in cur.log}
    assert not verbs & {"BEGIN", "START", "COMMIT", "END", "ROLLBACK", "ABORT", "SAVEPOINT", "RELEASE"}
    inserts = [q for q in cur.log if q.startswith("INSERT")]
    assert ['"cat"."ledger_event"' in inserts[0], '"events"."ledger_event"' in inserts[1]] == [True, True]


@pytest.mark.parametrize("fail", [False, True])
def test_in_tx_append_on_a_connection_closes_only_the_cursor_it_opened(fail: bool) -> None:
    cur = _Cursor(fail_at="INSERT" if fail else None)
    conn = _Connection(cur)
    if fail:
        with pytest.raises(LedgerEventTxError):
            append_ledger_event_in_tx(conn, **_EVENT)
    else:
        append_ledger_event_in_tx(conn, **_EVENT)
    assert (conn.opened, cur.closed) == (1, 1)


def test_in_tx_append_outside_a_transaction_fails_before_any_lock_or_write() -> None:
    cur = _Cursor(in_tx=False)
    with pytest.raises(LedgerEventError, match="open transaction required"):
        append_ledger_event_in_tx(cur, **_EVENT)
    assert cur.events == [] and not any("advisory" in q or "INSERT" in q for q in cur.log)


def test_session_value_of_the_probe_setting_cannot_pass_for_an_open_transaction() -> None:
    """With autocommit the local value is gone by the next statement and the session value shows through."""
    cur = _Cursor()
    for _ in range(2):
        append_ledger_event_in_tx(cur, **_EVENT)
    assert len(set(cur.probes)) == 2 and all(len(p) == 32 for p in cur.probes)
    for session_value in ("open", *cur.probes):
        autocommit = _Cursor(in_tx=False, session_probe=session_value)
        with pytest.raises(LedgerEventError, match="open transaction required"):
            append_ledger_event_in_tx(autocommit, **_EVENT)
        assert autocommit.events == [] and not any("advisory" in q or "INSERT" in q for q in autocommit.log)


@pytest.mark.parametrize("attr", ["sqlstate", "pgcode"])
@pytest.mark.parametrize(("state", "exposed"), [("40001", "40001"), ("40P01", "40P01"), ("55P03", None), ("23505", None)])
@pytest.mark.parametrize("fail_at", ["pg_advisory_xact_lock", "INSERT"])
def test_in_tx_append_redacts_driver_errors_and_keeps_only_retryable_sqlstates(
    attr: str, state: str, exposed: str | None, fail_at: str,
) -> None:
    cur = _Cursor(fail_at=fail_at, error=_DriverError(state, attr))
    with pytest.raises(LedgerEventTxError) as exc:
        append_ledger_event_in_tx(cur, **_EVENT)
    assert exc.value.sqlstate == exposed and exc.value.__cause__ is None
    assert str(exc.value) == "runtime_ops.ledger_event: storage_unavailable"
    assert sum(fail_at in q for q in cur.log) == 1


def test_pgcode_is_used_when_sqlstate_is_present_but_empty() -> None:
    error = _DriverError("40P01", "pgcode")
    error.sqlstate = None  # type: ignore[attr-defined]
    with pytest.raises(LedgerEventTxError) as exc:
        append_ledger_event_in_tx(_Cursor(fail_at="INSERT", error=error), **_EVENT)
    assert exc.value.sqlstate == "40P01"


@pytest.mark.parametrize("ch", ["\x00", "\x1f", "\x7f", "\x80", "\x9f", "\ud800", "\udbff", "\udc00", "\udfff"])
def test_control_characters_and_lone_surrogates_are_rejected_before_search_path_changes(ch: str) -> None:
    cur = _Cursor()
    for ref in (f"cut:{ch}", f"{ch}cut", f"cut{ch}:1"):
        with pytest.raises(ClosedValidationError, match="invalid entity_ref"):
            append_ledger_event_in_tx(cur, **{**_EVENT, "entity_ref": ref})
    assert cur.log == [] and cur.search_path == '"cat", public'
    append_ledger_event_in_tx(cur, **{**_EVENT, "entity_ref": "corte:a\u00e7\u00e3o\U0001f600"})  # a paired code point is fine


class _StoredRows:
    """Autocommit connection and cursor in one, serving fixed ``ledger_event`` rows to ``export_ledger_events``."""

    autocommit = True

    def __init__(self, rows: list[tuple[Any, ...]]) -> None:
        self.rows, self._last = rows, []

    def cursor(self) -> _StoredRows:
        return self

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        self._last = []
        if "current_schema" in sql:
            self._last = [("events",)]
        elif "WHERE event_seq =" in sql:
            self._last = [r for r in self.rows if r[0] == params[0]]
        elif "WHERE event_seq >" in sql:
            self._last = [r for r in self.rows if r[0] > params[0]]

    def fetchone(self) -> Any:
        return self._last[0] if self._last else None

    def fetchall(self) -> list[Any]:
        return self._last

    def close(self) -> None:
        pass


def _stored_chain(*refs: str) -> list[tuple[Any, ...]]:
    rows: list[tuple[Any, ...]] = []
    prev: str | None = None
    for seq, ref in enumerate(refs, start=1):
        digest = compute_ledger_event_digest(
            event_seq=seq, nonce=None, prev_event_digest=prev, **{**_EVENT, "entity_ref": ref})
        rows.append((seq, _EVENT["runtime_kind"], _EVENT["event_type"], ref, None, _AT, prev, digest))
        prev = digest
    return rows


@pytest.mark.parametrize("ch", ["\x7f", "\x01", "\x1b", "\x80", "\x9f"])
def test_rows_stored_under_the_earlier_grammar_export_while_new_appends_stay_strict(ch: str) -> None:
    rows = _stored_chain("cut:1", f"cut:{ch}:2", "cut:3")
    events = export_ledger_events(lambda: _StoredRows(rows))
    assert [e.entity_ref for e in events] == ["cut:1", f"cut:{ch}:2", "cut:3"]
    assert verify_ledger_event_chain(events) == rows[-1][7]
    assert export_ledger_events(lambda: _StoredRows(rows), after_seq=2) == events[2:]  # legacy row as the anchor
    assert diff_external_export(events, events[:1]).missing_from_restored == events[1:]

    tampered = [rows[0], (*rows[1][:3], f"cut:{ch}:x", *rows[1][4:]), rows[2]]
    with pytest.raises(LedgerEventError, match="event digest mismatch"):
        export_ledger_events(lambda: _StoredRows(tampered))

    def never_connect() -> Any:
        raise AssertionError("must be rejected before connecting")

    event = {**_EVENT, "entity_ref": f"cut:{ch}:2"}
    with pytest.raises(ClosedValidationError, match="invalid entity_ref"):
        append_ledger_event(never_connect, **event)
    cur = _Cursor()
    with pytest.raises(ClosedValidationError, match="invalid entity_ref"):
        append_ledger_event_in_tx(cur, **event)
    assert cur.log == []


@pytest.mark.parametrize("ref", ["cut:\ud800", "cut 1", "cut:\x85", "cut:\n", "", _SECRET])
def test_stored_rows_outside_the_earlier_grammar_are_still_corrupt(ref: str) -> None:
    row = (1, _EVENT["runtime_kind"], _EVENT["event_type"], ref, None, _AT, None, "sha256:" + "0" * 64)
    with pytest.raises(LedgerEventError, match="stored event row corrupted") as exc:
        export_ledger_events(lambda: _StoredRows([row]))
    assert "hunter2" not in str(exc.value)


def test_in_tx_append_rejects_bad_input_before_touching_the_transaction() -> None:
    cur = _Cursor()
    bad_fields: tuple[dict[str, Any], ...] = (
        {"runtime_kind": "mcp"}, {"event_type": "unknown"}, {"runtime_kind": ["provider"]}, {"entity_ref": "a b"},
        {"entity_ref": _SECRET}, {"nonce": ""}, {"recorded_at_utc": "yesterday"},
        {"schema_name": "pg_temp"}, {"schema_name": 'x"; DROP'}, {"schema_name": "Upper"}, {"schema_name": ""},
    )
    for bad in bad_fields:
        with pytest.raises(ClosedValidationError) as exc:
            append_ledger_event_in_tx(cur, **{**_EVENT, **bad})
        assert "hunter2" not in str(exc.value)
    assert cur.log == []
    for not_a_handle in (None, object(), _SECRET):
        with pytest.raises(ClosedValidationError, match="open cursor or connection required"):
            append_ledger_event_in_tx(not_a_handle, **_EVENT)


def test_recorder_has_the_frozen_positional_signature_and_validates_its_schema() -> None:
    cur = _Cursor()
    record = make_in_tx_event_recorder(schema_name="events")(
        cur, "catalog", "catalog_cut_committed", "cut:1", None, _AT)
    assert (record.runtime_kind, record.entity_ref, record.nonce, record.recorded_at_utc) == ("catalog", "cut:1", None, _AT)
    assert '"events"."ledger_event"' in cur.log[-2]
    with pytest.raises(ClosedValidationError):
        make_in_tx_event_recorder(schema_name="pg_catalog")


# ------------------------------------------------------------------ retryable failure observer


def test_retryable_observer_emits_running_totals_per_label_pair_and_alerts_at_the_threshold() -> None:
    sink = InMemoryRedactedSink()
    observe = make_tx_retryable_failure_observer(sink, observed_at_utc=lambda: _AT)
    records = [observe("provider", "40P01") for _ in range(5)] + [observe("catalog", "40001")]
    assert [r.value for r in records] == [1, 2, 3, 4, 5, 1]
    assert {r.signal_name for r in records} == {"tx_retryable_failure_total"}
    assert dict(records[-1].labels) == {"runtime_kind": "catalog", "sqlstate": "40001"}
    assert records[4].alert_triggered and not records[0].alert_triggered


def test_retryable_observer_rejects_unknown_labels_and_bad_wiring() -> None:
    sink = InMemoryRedactedSink()
    observe = make_tx_retryable_failure_observer(sink, observed_at_utc=lambda: _AT)
    for kind, state in (("provider", "55P03"), ("quarantine", "40001"), ("provider", _SECRET)):
        with pytest.raises(RedactionViolationError) as exc:
            observe(kind, state)
        assert "hunter2" not in str(exc.value)
    with pytest.raises(ClosedValidationError, match="SinkPort"):
        make_tx_retryable_failure_observer(object(), observed_at_utc=lambda: _AT)  # type: ignore[arg-type]
    with pytest.raises(ClosedValidationError, match="callable"):
        make_tx_retryable_failure_observer(sink, observed_at_utc=_AT)  # type: ignore[arg-type]


# ------------------------------------------------------------------ drill IDs and ratified bounds


def _report(drill_id: str, /, **overrides: Any) -> Any:
    kinds = sorted(_REQUIRED_RUNTIMES[drill_id]) if drill_id in _REQUIRED_RUNTIMES else ["d4", "catalog", "provider"]
    inventories = tuple(_make_inventory(k, f"s_{k}") for k in kinds)
    args: dict[str, Any] = {
        "drill_id": drill_id, "source_system_id": "sys-a", "target_system_id": "sys-b", "rto_ms": 1,
        "source_inventories": inventories, "target_inventories": inventories,
        **{f"{k}_verified": k in kinds for k in ("d4", "catalog", "provider")},
        "rpo_seconds": 0 if drill_id == "R-03" else None, **overrides,
    }
    return build_restore_drill_report(**args)


@pytest.mark.parametrize("drill_id", [*(f"R-0{n}" for n in range(1, 8)), "F-01", "F-02", "F-03"])
def test_every_ratified_drill_id_builds_a_passed_report_and_requires_its_runtimes(drill_id: str) -> None:
    report = _report(drill_id)
    body = json.loads(report.canonical_json())
    assert (body["drill_id"], body["status"]) == (drill_id, "passed")
    with pytest.raises(RestoreVerificationError):
        _report(drill_id, source_inventories=(), target_inventories=())
    first = sorted(_REQUIRED_RUNTIMES[drill_id])[0]
    with pytest.raises(RestoreVerificationError, match="flag must be True"):
        _report(drill_id, **{f"{first}_verified": False})


@pytest.mark.parametrize("bad", ["R-00", "R-08", "F-00", "F-04", "r-01", "", None, 1, ["R-01"]])
def test_unratified_drill_ids_are_rejected(bad: Any) -> None:
    with pytest.raises(ClosedValidationError, match="unsupported drill_id"):
        _report("R-01", drill_id=bad)


def test_rto_bound_is_enforced_on_passed_drills_only() -> None:
    assert _report("R-01", rto_ms=MAX_RTO_MS).rto_ms == 1_800_000
    with pytest.raises(RestoreVerificationError, match="RTO"):
        _report("R-01", rto_ms=MAX_RTO_MS + 1)
    failed = _report("R-01", rto_ms=MAX_RTO_MS + 1, status="failed")
    assert failed.to_dict()["status"] == "failed"
    with pytest.raises(RestoreVerificationError, match="flag must be True"):  # never relaxes verification
        _report("R-01", rto_ms=MAX_RTO_MS + 1, status="failed", d4_verified=False)


def test_rpo_bound_is_enforced_on_every_passed_drill_and_measured_for_r03() -> None:
    assert _report("R-03", rpo_seconds=MAX_RPO_SECONDS).to_dict()["rpo_seconds"] == 300
    with pytest.raises(RestoreVerificationError, match="RPO"):
        _report("R-03", rpo_seconds=301)
    with pytest.raises(RestoreVerificationError, match="requires a measured rpo_seconds"):
        _report("R-03", rpo_seconds=None)
    assert _report("R-03", rpo_seconds=301, status="failed").rpo_seconds == 301
    for drill_id in (*(f"R-0{n}" for n in range(1, 8)), "F-01", "F-02", "F-03"):
        assert _report(drill_id, rpo_seconds=MAX_RPO_SECONDS).rpo_seconds == 300
        with pytest.raises(RestoreVerificationError, match="RPO"):
            _report(drill_id, rpo_seconds=MAX_RPO_SECONDS + 1)
        assert _report(drill_id, rpo_seconds=MAX_RPO_SECONDS + 1, status="failed").rpo_seconds == 301
    assert _report("R-01", rpo_seconds=None).rpo_seconds is None  # optional outside R-03


def test_malformed_sla_values_are_rejected_for_every_status() -> None:
    for status in ("passed", "failed"):
        for bad in (-1, 1.0, True, "1", MAX_JCS_SAFE_INT + 1):
            with pytest.raises(ClosedValidationError, match="invalid rpo_seconds"):
                _report("R-03", rpo_seconds=bad, status=status)
            with pytest.raises(ClosedValidationError, match="invalid rto_ms"):
                _report("R-03", rto_ms=bad, status=status)
    for bad_status in ("ok", "", None, True):
        with pytest.raises(ClosedValidationError, match="invalid drill status"):
            _report("R-03", status=bad_status)


def _construct(report: RestoreDrillReport, **overrides: Any) -> RestoreDrillReport:
    return RestoreDrillReport(**{name: getattr(report, name) for name in report.__dataclass_fields__} | overrides)


@pytest.mark.parametrize("make", [_construct, replace], ids=["constructor", "replace"])
def test_report_itself_enforces_the_sla_on_every_construction_path(make: Any) -> None:
    r01, r03 = _report("R-01"), _report("R-03")
    assert make(r03, rpo_seconds=MAX_RPO_SECONDS, rto_ms=MAX_RTO_MS).rpo_seconds == 300
    with pytest.raises(RestoreVerificationError, match="requires a measured rpo_seconds"):
        make(r03, rpo_seconds=None)
    with pytest.raises(RestoreVerificationError, match="requires a measured rpo_seconds"):
        make(r01, drill_id="R-03")
    for report in (r01, r03):
        with pytest.raises(RestoreVerificationError, match="RPO"):
            make(report, rpo_seconds=MAX_RPO_SECONDS + 1)
        with pytest.raises(RestoreVerificationError, match="RTO"):
            make(report, rto_ms=MAX_RTO_MS + 1)
        failed = make(report, rpo_seconds=MAX_RPO_SECONDS + 1, rto_ms=MAX_RTO_MS + 1, status="failed")
        with pytest.raises(RestoreVerificationError):
            make(failed, status="passed")
    for bad, message in (
        ({"drill_id": "R-08"}, "unsupported drill_id"), ({"drill_id": ["R-01"]}, "unsupported drill_id"),
        ({"status": "ok"}, "invalid drill status"), ({"rto_ms": True}, "invalid rto_ms"),
        ({"rpo_seconds": -1}, "invalid rpo_seconds"),
    ):
        with pytest.raises(ClosedValidationError, match=message):
            make(r01, **bad)


# ------------------------------------------------------------------ new inventories


def test_new_inventories_cover_exact_tables_with_c_collated_text_keys() -> None:
    order = {kind: {name: cols for name, cols, _ in _RUNTIME_TABLE_SPECS[kind]} for kind in ("ledger_event", "mcp")}
    assert order == {
        "ledger_event": {"ledger_event": (("event_seq", False),)},
        "mcp": {
            "served_snapshot_history": (("cell_ref", True), ("served_epoch", False)),
            "served_snapshot_pointer": (("cell_ref", True),),
        },
    }
    for kind in order:
        names = [name for name, _, _ in _RUNTIME_TABLE_SPECS[kind]]
        assert names == sorted(names)
    with pytest.raises(ClosedValidationError, match="unknown runtime_kind"):
        compute_schema_inventory(lambda: None, runtime_kind="events", schema_name="x")
