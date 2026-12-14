"""Unit tests (no PostgreSQL required) for external anchors, ledger_event chain, and §6 observability."""
from __future__ import annotations

from dataclasses import replace
import json

import pytest

from smart_ads.contracts.jcs import MAX_JCS_SAFE_INT
from smart_ads.contracts.scalars import ClosedValidationError
from tools.runtime_ops import (
    SIGNAL_CATALOG,
    ExternalAnchorError,
    ExternalAnchorRecord,
    InMemoryExternalAnchorStore,
    InMemoryRedactedSink,
    LedgerEventError,
    LedgerEventRecord,
    ObservabilityRecord,
    RedactionViolationError,
    RuntimeOpsError,
    collect_pg_observability_snapshot,
    compute_ledger_event_digest,
    diff_external_export,
    emit_runtime_signal,
    export_ledger_events,
    install_ledger_event_schema,
    validate_observability_record,
    verify_ledger_event_chain,
    verify_ledger_event_schema,
    verify_restored_against_external_anchor,
)

_TS1 = "2026-12-14T00:00:00Z"
_TS2 = "2026-12-14T00:01:00Z"
_DIG1 = "sha256:" + "1" * 64
_DIG2 = "sha256:" + "2" * 64
_DIG3 = "sha256:" + "3" * 64
_SIG = "sha256:" + "a" * 64


class _AnchorVerifier:
    def __init__(self, ok: bool = True, *, boom: bool = False) -> None:
        self._ok = ok
        self._boom = boom

    def verify_anchor(self, anchor: ExternalAnchorRecord) -> bool:
        if self._boom:
            raise RuntimeError("kms_secret_unavailable")
        return self._ok


def _anchor(
    *,
    seq: int = 1,
    cat_epoch: int = 2,
    cat_digest: str = _DIG2,
    d4_epoch: int = 2,
    d4_digest: str | None = _DIG2,
    ev_seq: int = 4,
    ev_digest: str | None = _DIG2,
) -> ExternalAnchorRecord:
    return ExternalAnchorRecord(
        anchor_id=f"anchor:{seq}",
        anchor_seq=seq,
        catalog_head_epoch=cat_epoch,
        catalog_head_digest=cat_digest,
        d4_floor_epoch=d4_epoch,
        d4_floor_head_digest=d4_digest,
        ledger_event_seq=ev_seq,
        ledger_event_digest=ev_digest,
        anchored_at_utc=_TS1,
        signature_digest=_SIG,
    )


def test_external_anchor_store_and_r05_verification_fail_closed() -> None:
    store = InMemoryExternalAnchorStore()
    a1 = _anchor(seq=1, cat_epoch=2, cat_digest=_DIG2, d4_epoch=2, d4_digest=_DIG2, ev_seq=4, ev_digest=_DIG2)
    with pytest.raises(ExternalAnchorError, match="missing external anchor"):
        verify_restored_against_external_anchor(
            anchor_port=store, verifier=_AnchorVerifier(True),
            catalog_head_epoch=2, catalog_head_digest=_DIG2, d4_floor_epoch=2, d4_floor_head_digest=_DIG2,
            ledger_event_seq=4, ledger_event_digest=_DIG2,
        )

    store.publish_anchor(a1)
    assert a1.canonical_json() and a1.digest().startswith("sha256:")
    with pytest.raises(ExternalAnchorError, match="anchor_seq must advance"):
        store.publish_anchor(_anchor(seq=1))
    with pytest.raises(ExternalAnchorError, match="catalog regressed"):
        store.publish_anchor(_anchor(seq=2, cat_epoch=1))
    with pytest.raises(ExternalAnchorError, match="catalog same-epoch fork"):
        store.publish_anchor(_anchor(seq=2, cat_epoch=2, cat_digest=_DIG3))
    with pytest.raises(ExternalAnchorError, match="d4 regressed"):
        store.publish_anchor(_anchor(seq=2, d4_epoch=1, d4_digest=_DIG1))
    with pytest.raises(ExternalAnchorError, match="d4 same-epoch fork"):
        store.publish_anchor(_anchor(seq=2, d4_epoch=2, d4_digest=_DIG3))
    with pytest.raises(ExternalAnchorError, match="ledger_event regressed"):
        store.publish_anchor(_anchor(seq=2, ev_seq=3, ev_digest=_DIG1))
    with pytest.raises(ExternalAnchorError, match="ledger_event same-epoch fork"):
        store.publish_anchor(_anchor(seq=2, ev_seq=4, ev_digest=_DIG3))

    # Biconditional d4_floor_epoch == 0 <-> d4_floor_head_digest is None and redacted timestamp checks
    with pytest.raises(ClosedValidationError, match="d4_floor_head_digest required iff"):
        _anchor(seq=2, d4_epoch=0, d4_digest=_DIG1)
    with pytest.raises(ClosedValidationError, match="d4_floor_head_digest required iff"):
        _anchor(seq=2, d4_epoch=1, d4_digest=None)
    with pytest.raises(ClosedValidationError, match="invalid anchor.anchored_at_utc") as ts_exc:
        ExternalAnchorRecord(
            "anchor:badts", 2, 2, _DIG2, 2, _DIG2, 4, _DIG2, "2026-12-14-secret-ts", _SIG,
        )
    assert "secret" not in str(ts_exc.value)
    with pytest.raises(ClosedValidationError, match="d4_floor_head_digest required iff"):
        verify_restored_against_external_anchor(
            anchor_port=store, verifier=_AnchorVerifier(True),
            catalog_head_epoch=2, catalog_head_digest=_DIG2, d4_floor_epoch=0, d4_floor_head_digest=_DIG1,
        )

    # Matching restored state succeeds
    verified = verify_restored_against_external_anchor(
        anchor_port=store, verifier=_AnchorVerifier(True),
        catalog_head_epoch=2, catalog_head_digest=_DIG2, d4_floor_epoch=2, d4_floor_head_digest=_DIG2,
        ledger_event_seq=4, ledger_event_digest=_DIG2,
    )
    assert verified == a1

    # Bad / crashing verifier fails closed without leaking error details
    with pytest.raises(ExternalAnchorError, match="signature invalid"):
        verify_restored_against_external_anchor(
            anchor_port=store, verifier=_AnchorVerifier(False),
            catalog_head_epoch=2, catalog_head_digest=_DIG2, d4_floor_epoch=2, d4_floor_head_digest=_DIG2,
            ledger_event_seq=4, ledger_event_digest=_DIG2,
        )
    with pytest.raises(ExternalAnchorError, match="signature invalid") as boom_exc:
        verify_restored_against_external_anchor(
            anchor_port=store, verifier=_AnchorVerifier(boom=True),
            catalog_head_epoch=2, catalog_head_digest=_DIG2, d4_floor_epoch=2, d4_floor_head_digest=_DIG2,
            ledger_event_seq=4, ledger_event_digest=_DIG2,
        )
    assert "kms_secret" not in str(boom_exc.value)

    # Store error is redacted
    class _BrokenStore:
        def publish_anchor(self, anchor: ExternalAnchorRecord) -> None:
            pass

        def latest_anchor(self) -> ExternalAnchorRecord | None:
            raise RuntimeError("postgresql://user:secret@host/db")

    with pytest.raises(RuntimeOpsError, match="^runtime_ops.anchor: storage_unavailable$") as st_exc:
        verify_restored_against_external_anchor(
            anchor_port=_BrokenStore(), verifier=_AnchorVerifier(True),
            catalog_head_epoch=2, catalog_head_digest=_DIG2, d4_floor_epoch=2, d4_floor_head_digest=_DIG2,
        )
    assert "secret" not in str(st_exc.value)

    # R-05: catalog head regressed / forked, D4 floor regressed / forked, ledger_event regressed / forked
    with pytest.raises(ExternalAnchorError, match="catalog head regressed"):
        verify_restored_against_external_anchor(
            anchor_port=store, verifier=_AnchorVerifier(True),
            catalog_head_epoch=1, catalog_head_digest=_DIG1, d4_floor_epoch=2, d4_floor_head_digest=_DIG2,
            ledger_event_seq=4, ledger_event_digest=_DIG2,
        )
    with pytest.raises(ExternalAnchorError, match="catalog head regressed"):
        verify_restored_against_external_anchor(
            anchor_port=store, verifier=_AnchorVerifier(True),
            catalog_head_epoch=2, catalog_head_digest=_DIG3, d4_floor_epoch=2, d4_floor_head_digest=_DIG2,
            ledger_event_seq=4, ledger_event_digest=_DIG2,
        )
    with pytest.raises(ExternalAnchorError, match="d4 floor regressed"):
        verify_restored_against_external_anchor(
            anchor_port=store, verifier=_AnchorVerifier(True),
            catalog_head_epoch=2, catalog_head_digest=_DIG2, d4_floor_epoch=1, d4_floor_head_digest=_DIG1,
            ledger_event_seq=4, ledger_event_digest=_DIG2,
        )
    with pytest.raises(ExternalAnchorError, match="ledger_event regressed"):
        verify_restored_against_external_anchor(
            anchor_port=store, verifier=_AnchorVerifier(True),
            catalog_head_epoch=2, catalog_head_digest=_DIG2, d4_floor_epoch=2, d4_floor_head_digest=_DIG2,
            ledger_event_seq=3, ledger_event_digest=_DIG1,
        )

    # R-05 ancestry checks when restored state is strictly ahead of anchor
    with pytest.raises(ExternalAnchorError, match="catalog ahead of anchor"):
        verify_restored_against_external_anchor(
            anchor_port=store, verifier=_AnchorVerifier(True),
            catalog_head_epoch=3, catalog_head_digest=_DIG3, d4_floor_epoch=2, d4_floor_head_digest=_DIG2,
            ledger_event_seq=4, ledger_event_digest=_DIG2, catalog_anchor_epoch_digest=_DIG1,
        )
    with pytest.raises(ExternalAnchorError, match="d4 ahead of anchor"):
        verify_restored_against_external_anchor(
            anchor_port=store, verifier=_AnchorVerifier(True),
            catalog_head_epoch=3, catalog_head_digest=_DIG3, d4_floor_epoch=3, d4_floor_head_digest=_DIG3,
            ledger_event_seq=4, ledger_event_digest=_DIG2,
            catalog_anchor_epoch_digest=_DIG2, d4_anchor_floor_verified=False,
        )
    with pytest.raises(ExternalAnchorError, match="ledger_event ahead of anchor"):
        verify_restored_against_external_anchor(
            anchor_port=store, verifier=_AnchorVerifier(True),
            catalog_head_epoch=3, catalog_head_digest=_DIG3, d4_floor_epoch=3, d4_floor_head_digest=_DIG3,
            ledger_event_seq=5, ledger_event_digest=_DIG3,
            catalog_anchor_epoch_digest=_DIG2, d4_anchor_floor_verified=True, ledger_event_anchor_seq_digest=_DIG1,
        )
    assert verify_restored_against_external_anchor(
        anchor_port=store, verifier=_AnchorVerifier(True),
        catalog_head_epoch=3, catalog_head_digest=_DIG3, d4_floor_epoch=3, d4_floor_head_digest=_DIG3,
        ledger_event_seq=5, ledger_event_digest=_DIG3,
        catalog_anchor_epoch_digest=_DIG2, d4_anchor_floor_verified=True, ledger_event_anchor_seq_digest=_DIG2,
    ) == a1

    # Monotonic seq=2 advance succeeds
    a2 = _anchor(seq=2, cat_epoch=3, cat_digest=_DIG3, d4_epoch=3, d4_digest=_DIG3, ev_seq=5, ev_digest=_DIG3)
    store.publish_anchor(a2)
    assert store.latest_anchor() == a2


def _ev(seq: int, etype: str, ref: str, prev: str | None, *, nonce: str | None = None, rkind: str = "provider") -> LedgerEventRecord:
    dig = compute_ledger_event_digest(
        event_seq=seq, runtime_kind=rkind, event_type=etype, entity_ref=ref,
        nonce=nonce, recorded_at_utc=_TS1 if seq == 1 else _TS2, prev_event_digest=prev,
    )
    return LedgerEventRecord(seq, rkind, etype, ref, nonce, _TS1 if seq == 1 else _TS2, prev, dig)


def test_ledger_event_chain_verification_and_export_diff() -> None:
    e1 = _ev(1, "reservation_created", "res:1", None, nonce="n-1")
    e2 = _ev(2, "reservation_consumed", "res:1", e1.event_digest, nonce="n-1")
    e3 = _ev(3, "reservation_created", "res:2", e2.event_digest, nonce="n-2")
    e4 = _ev(4, "reservation_consumed", "res:2", e3.event_digest, nonce="n-2")

    assert verify_ledger_event_chain((e1, e2, e3, e4)) == e4.event_digest
    diff = diff_external_export((e1, e2, e3, e4), (e1, e2))
    assert diff.common_prefix_seq == 2
    assert diff.diverged_at_seq is None
    assert diff.missing_from_restored == (e3, e4)
    assert diff.extra_in_restored == ()
    assert diff.lost_window_nonces == ("n-2",)
    assert diff.lost_window_entity_refs == ("res:2",)
    assert json.loads(diff.canonical_json())["lost_window_nonces"] == ["n-2"]

    # Divergent branch detection
    e3_alt = _ev(3, "reservation_in_doubt", "res:3", e2.event_digest, nonce="n-3")
    fork_diff = diff_external_export((e1, e2, e3), (e1, e2, e3_alt))
    assert fork_diff.common_prefix_seq == 2 and fork_diff.diverged_at_seq == 3
    assert fork_diff.lost_window_nonces == ("n-2", "n-3")

    # Broken chain / forged digest rejected
    with pytest.raises(LedgerEventError, match="broken hash chain"):
        verify_ledger_event_chain((e1, e3))
    with pytest.raises(LedgerEventError, match="event digest mismatch"):
        verify_ledger_event_chain((replace(e1, event_digest=_DIG3),))
    with pytest.raises(ClosedValidationError, match="sensitive marker"):
        _ev(1, "reservation_created", "postgresql://user:pw@host/db", None)
    for bad_seq_input in ("", b""):
        with pytest.raises(ClosedValidationError, match="must be a sequence"):
            diff_external_export(bad_seq_input, ())  # type: ignore[arg-type]
    with pytest.raises(ClosedValidationError, match="invalid expected_start_seq"):
        verify_ledger_event_chain((), expected_start_seq=0, expected_prev_digest=None)
    with pytest.raises(ClosedValidationError, match="expected_prev_digest mismatch"):
        verify_ledger_event_chain((), expected_start_seq=2, expected_prev_digest=None)
    with pytest.raises(ClosedValidationError, match="expected_prev_digest mismatch"):
        verify_ledger_event_chain((), expected_start_seq=1, expected_prev_digest=_DIG1)


def test_ledger_events_fake_pg_validation_and_redaction() -> None:
    class _FakeCursor:
        def __init__(self, *, schema: str = "prod_schema", row_by_query: dict[str, list[object]] | None = None) -> None:
            self._schema = schema
            self._rows_map = row_by_query or {}
            self._last: list[object] = []

        def execute(self, sql: str, params: object = ()) -> None:
            del params
            if "current_schema" in sql:
                self._last = [(self._schema,)]
            elif "WHERE event_seq =" in sql:
                self._last = self._rows_map.get("anchor", [])
            elif "WHERE event_seq >" in sql:
                self._last = self._rows_map.get("rows", [])
            else:
                self._last = []

        def fetchone(self) -> object:
            return self._last[0] if self._last else None

        def fetchall(self) -> list[object]:
            return list(self._last)

        def close(self) -> None:
            pass

    class _FakeConn:
        autocommit = True

        def __init__(self, cur: _FakeCursor) -> None:
            self._cur = cur

        def cursor(self) -> _FakeCursor:
            return self._cur

        def close(self) -> None:
            pass

    for bad_schema in ("pg_temp", "pg_temp_42", "pg_catalog"):
        with pytest.raises(LedgerEventError, match="permanent active schema required"):
            install_ledger_event_schema(lambda s=bad_schema: _FakeConn(_FakeCursor(schema=s)))
        with pytest.raises(LedgerEventError, match="permanent active schema required"):
            verify_ledger_event_schema(lambda s=bad_schema: _FakeConn(_FakeCursor(schema=s)))

    # Missing after_seq anchor row fails closed
    with pytest.raises(LedgerEventError, match="after_seq anchor missing"):
        export_ledger_events(lambda: _FakeConn(_FakeCursor(row_by_query={"anchor": []})), after_seq=1)

    # Corrupted stored row & digest mismatch raise LedgerEventError
    bad_shape_row = (1, "provider", "reservation_created", "res:bad", None, "bad-ts-secret", None, _DIG1)
    with pytest.raises(LedgerEventError, match="stored event row corrupted") as cor_exc:
        export_ledger_events(lambda: _FakeConn(_FakeCursor(row_by_query={"rows": [bad_shape_row]})), after_seq=0)
    assert "secret" not in str(cor_exc.value)

    e1 = _ev(1, "reservation_created", "res:1", None, nonce="n-1")
    tampered_row = (e1.event_seq, e1.runtime_kind, e1.event_type, e1.entity_ref, e1.nonce, e1.recorded_at_utc, e1.prev_event_digest, _DIG3)
    with pytest.raises(LedgerEventError, match="event digest mismatch"):
        export_ledger_events(lambda: _FakeConn(_FakeCursor(row_by_query={"rows": [tampered_row]})), after_seq=0)


def test_a19_observability_catalog_alerts_and_strict_redaction() -> None:
    sink = InMemoryRedactedSink()
    sample_labels: dict[str, dict[str, str]] = {
        "reservation_state_total": {"state": "in_doubt"},
        "oldest_reserved_age_seconds": {"runtime_kind": "provider"},
        "oldest_cut_intent_age_seconds": {"runtime_kind": "catalog"},
        "open_cut_intent_total": {"runtime_kind": "catalog"},
        "cas_conflict_total": {"runtime_kind": "catalog", "reason": "stale_head"},
        "lock_wait_ms": {"runtime_kind": "d4"},
        "lock_timeout_total": {"runtime_kind": "provider"},
        "tx_retryable_failure_total": {"runtime_kind": "catalog", "sqlstate": "40001"},
        "dispatch_session_loss_total": {"runtime_kind": "provider"},
        "clock_rejection_total": {"runtime_kind": "d4", "reason": "rollback"},
        "pin_divergence_total": {"runtime_kind": "d4"},
        "db_commit_latency_ms": {"runtime_kind": "provider"},
        "db_reactivation_latency_ms": {"runtime_kind": "provider"},
        "backup_export_age_seconds": {"status": "failed"},
        "restore_drill_age_seconds": {"drill_id": "R-07"},
        "cross_store_verification_event": {"status": "diverged"},
    }
    assert set(sample_labels) == set(SIGNAL_CATALOG)
    for sig, lbls in sample_labels.items():
        emit_runtime_signal(sink, signal_name=sig, value=100, labels=lbls, observed_at_utc=_TS1)
    assert len(sink.records()) == len(SIGNAL_CATALOG)
    assert any(r.signal_name == "reservation_state_total" and r.alert_triggered for r in sink.alerts())
    assert json.loads(sink.canonical_json())

    # Forbidden sensitive keys, substrings, values, and non-finite numbers fail closed
    for bad_key in ("tenant_ref", "campaign_id", "credential", "password", "dsn", "nonce", "payload"):
        with pytest.raises(RedactionViolationError, match="forbidden sensitive label key"):
            emit_runtime_signal(
                sink, signal_name="pin_divergence_total", value=1,
                labels={"runtime_kind": "d4", bad_key: "x"}, observed_at_utc=_TS1,
            )
    for bad_val in ("postgresql://u:p@h/db", "tenant:123", "campaign:999", "secret=abc"):
        with pytest.raises(RedactionViolationError, match="sensitive substring"):
            emit_runtime_signal(
                sink, signal_name="pin_divergence_total", value=1,
                labels={"runtime_kind": bad_val}, observed_at_utc=_TS1,
            )
    for bad_num in (-1, True, 1.5, 0.0, float("nan"), float("inf"), MAX_JCS_SAFE_INT + 1):
        with pytest.raises(RedactionViolationError):
            emit_runtime_signal(
                sink, signal_name="pin_divergence_total", value=bad_num,  # type: ignore[arg-type]
                labels={"runtime_kind": "d4"}, observed_at_utc=_TS1,
            )

    class _SubInt(int):
        pass

    with pytest.raises(RedactionViolationError, match="JCS-safe"):
        emit_runtime_signal(
            sink, signal_name="pin_divergence_total", value=_SubInt(1),
            labels={"runtime_kind": "d4"}, observed_at_utc=_TS1,
        )
    rec = emit_runtime_signal(
        sink, signal_name="reservation_state_total", value=5, labels={"state": "reserved"}, observed_at_utc=_TS1,
    )
    assert rec.alert_triggered is False and json.loads(rec.canonical_json())["value"] == 5

    assert emit_runtime_signal(
        sink, signal_name="backup_export_age_seconds", value=0, labels={"status": "failed"}, observed_at_utc=_TS1,
    ).alert_triggered is True
    assert emit_runtime_signal(
        sink, signal_name="backup_export_age_seconds", value=10, labels={"status": "ok"}, observed_at_utc=_TS1,
    ).alert_triggered is False
    assert emit_runtime_signal(
        sink, signal_name="cross_store_verification_event", value=0, labels={"status": "diverged"}, observed_at_utc=_TS1,
    ).alert_triggered is True
    assert emit_runtime_signal(
        sink, signal_name="cross_store_verification_event", value=1, labels={"status": "clean"}, observed_at_utc=_TS1,
    ).alert_triggered is False

    # Redacted timestamp and external sink errors
    with pytest.raises(RedactionViolationError, match="invalid timestamp") as ts_exc:
        emit_runtime_signal(
            sink, signal_name="pin_divergence_total", value=1,
            labels={"runtime_kind": "d4"}, observed_at_utc="2026-12-14-secret-tz",
        )
    assert "secret" not in str(ts_exc.value)

    class _ExplodingSink:
        def emit(self, record: ObservabilityRecord) -> None:
            del record
            raise RuntimeError("postgresql://sink_user:secret@host/obs")

    with pytest.raises(RuntimeOpsError, match="^runtime_ops.obs: sink_unavailable$") as sink_exc:
        emit_runtime_signal(
            _ExplodingSink(), signal_name="pin_divergence_total", value=1,
            labels={"runtime_kind": "d4"}, observed_at_utc=_TS1,
        )
    assert "secret" not in str(sink_exc.value)

    # Direct ObservabilityRecord construction enforces spec, sorted immutable labels, and alert flag
    with pytest.raises(RedactionViolationError, match="outside allowlist"):
        validate_observability_record(
            ObservabilityRecord("pin_divergence_total", "counter", 1, (("runtime_kind", "evil"),), _TS1, True, "any_occurrence"),
        )
    with pytest.raises(RedactionViolationError, match="alert_triggered mismatches"):
        ObservabilityRecord("pin_divergence_total", "counter", 1, (("runtime_kind", "d4"),), _TS1, False, "any_occurrence")
    with pytest.raises(RedactionViolationError, match="labels must be sorted"):
        ObservabilityRecord(
            "cas_conflict_total", "counter", 1,
            (("runtime_kind", "catalog"), ("reason", "stale_head")), _TS1, False, "abnormal_trend",
        )
    with pytest.raises(RedactionViolationError, match="immutable tuple"):
        ObservabilityRecord("pin_divergence_total", "counter", 1, {"runtime_kind": "d4"}, _TS1, True, "any_occurrence")  # type: ignore[arg-type]

    # collect_pg_observability_snapshot validates sink before connect and rejects unknown DB state
    connect_calls = 0

    def _never_connect() -> object:
        nonlocal connect_calls
        connect_calls += 1
        raise AssertionError("should not connect before sink check")

    with pytest.raises(ClosedValidationError, match="ObservabilitySinkPort required"):
        collect_pg_observability_snapshot(
            _never_connect, provider_schema="prov", catalog_schema="cat", observed_at_utc=_TS1, sink="bad",  # type: ignore[arg-type]
        )
    assert connect_calls == 0

    class _UnknownStateCur:
        def __init__(self) -> None:
            self._q = ""

        def execute(self, sql: str) -> None:
            self._q = sql

        def fetchall(self) -> list[tuple[str, int]]:
            return [("reserved", 1), ("tampered_state", 2)] if "reservation" in self._q else []

        def fetchone(self) -> tuple[int]:
            return (0,)

        def close(self) -> None:
            pass

    class _UnknownStateConn:
        autocommit = True

        def cursor(self) -> _UnknownStateCur:
            return _UnknownStateCur()

        def close(self) -> None:
            pass

    with pytest.raises(RedactionViolationError, match="unexpected reservation state"):
        collect_pg_observability_snapshot(
            _UnknownStateConn, provider_schema="prov", catalog_schema="cat", observed_at_utc=_TS1, sink=sink,
        )
