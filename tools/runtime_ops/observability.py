"""Redacted ADR-0002 §6 observability signals and PostgreSQL snapshot collector (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final, Protocol, runtime_checkable

from smart_ads.contracts.jcs import MAX_JCS_SAFE_INT, canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError, validate_envelope_timestamp_utc
from tools.runtime_ops.table_digest import (
    RuntimeOpsError,
    _quiet_close,
    _quiet_rollback,
    _validate_autocommit_conn,
    _validate_pg_ident,
)

_FORBIDDEN_LABEL_KEYS: Final[frozenset[str]] = frozenset({
    "tenant_id", "tenant_ref", "campaign_id", "account_ref", "binding_ref", "credential",
    "token", "secret", "password", "dsn", "host", "payload", "nonce", "query", "error", "sql",
})
_SENSITIVE_SUBSTRINGS: Final[tuple[str, ...]] = (
    "postgres://", "postgresql://", "host=", "user=", "password=", "secret=",
    "token=", "bearer ", "tenant:", "campaign:", "account:", "binding:", "principal:",
)


class RedactionViolationError(RuntimeOpsError):
    """Observability signal contained unredacted, sensitive, or non-allowlisted fields."""


@dataclass(frozen=True, slots=True)
class SignalSpec:
    """Allowlisted ADR-0002 §6 metric/event schema and alert condition."""

    signal_name: str
    metric_type: str
    allowed_labels: dict[str, frozenset[str]]
    alert_policy: str
    alert_threshold: int | None = None
    alert_label_match: tuple[str, str] | None = None
    alert_on_label: tuple[str, str] | None = None


SIGNAL_CATALOG: Final[dict[str, SignalSpec]] = {
    "reservation_state_total": SignalSpec(
        "reservation_state_total", "counter", {"state": frozenset({"reserved", "consumed", "in_doubt"})},
        "human_review_on_in_doubt", alert_threshold=1, alert_label_match=("state", "in_doubt"),
    ),
    "oldest_reserved_age_seconds": SignalSpec(
        "oldest_reserved_age_seconds", "gauge", {"runtime_kind": frozenset({"provider"})},
        "investigate_over_threshold", alert_threshold=300,
    ),
    "oldest_cut_intent_age_seconds": SignalSpec(
        "oldest_cut_intent_age_seconds", "gauge", {"runtime_kind": frozenset({"catalog"})},
        "reconcile_stuck_intent", alert_threshold=60,
    ),
    "open_cut_intent_total": SignalSpec(
        "open_cut_intent_total", "gauge", {"runtime_kind": frozenset({"catalog"})},
        "reconcile_open_intent", alert_threshold=1,
    ),
    "cas_conflict_total": SignalSpec(
        "cas_conflict_total", "counter",
        {"runtime_kind": frozenset({"d4", "catalog", "provider"}),
         "reason": frozenset({"stale_head", "duplicate_pair", "duplicate_nonce", "quarantined"})},
        "abnormal_trend", alert_threshold=10,
    ),
    "lock_wait_ms": SignalSpec("lock_wait_ms", "histogram", {"runtime_kind": frozenset({"d4", "catalog", "provider"})}, "frequent_contention", alert_threshold=1000),
    "lock_timeout_total": SignalSpec("lock_timeout_total", "counter", {"runtime_kind": frozenset({"d4", "catalog", "provider"})}, "frequent_lock_timeout", alert_threshold=1),
    "tx_retryable_failure_total": SignalSpec(
        "tx_retryable_failure_total", "counter",
        {"runtime_kind": frozenset({"d4", "catalog", "provider"}), "sqlstate": frozenset({"40001", "40P01"})},
        "rate_above_normal", alert_threshold=5,
    ),
    "dispatch_session_loss_total": SignalSpec("dispatch_session_loss_total", "counter", {"runtime_kind": frozenset({"provider"})}, "any_occurrence", alert_threshold=1),
    "clock_rejection_total": SignalSpec(
        "clock_rejection_total", "counter",
        {"runtime_kind": frozenset({"d4", "provider"}), "reason": frozenset({"rollback", "expired", "excessive_uncertainty"})},
        "clock_rejection_trend", alert_threshold=3,
    ),
    "pin_divergence_total": SignalSpec("pin_divergence_total", "counter", {"runtime_kind": frozenset({"d4"})}, "any_occurrence", alert_threshold=1),
    "db_commit_latency_ms": SignalSpec("db_commit_latency_ms", "histogram", {"runtime_kind": frozenset({"d4", "catalog", "provider"})}, "preserve_60s_margin", alert_threshold=5000),
    "db_reactivation_latency_ms": SignalSpec("db_reactivation_latency_ms", "histogram", {"runtime_kind": frozenset({"d4", "catalog", "provider"})}, "preserve_60s_margin", alert_threshold=5000),
    "backup_export_age_seconds": SignalSpec(
        "backup_export_age_seconds", "gauge", {"status": frozenset({"ok", "failed"})},
        "above_rpo_target", alert_threshold=3600, alert_on_label=("status", "failed"),
    ),
    "restore_drill_age_seconds": SignalSpec(
        "restore_drill_age_seconds", "gauge",
        {"drill_id": frozenset({"R-01", "R-02", "R-03", "R-04", "R-05", "R-06", "R-07"})},
        "above_agreed_interval", alert_threshold=604800,
    ),
    "cross_store_verification_event": SignalSpec(
        "cross_store_verification_event", "event", {"status": frozenset({"clean", "diverged"})},
        "any_divergence", alert_threshold=None, alert_on_label=("status", "diverged"),
    ),
}


def _compute_alert_triggered(spec: SignalSpec, value: int, label_dict: Mapping[str, str]) -> bool:
    if spec.alert_on_label is not None and label_dict.get(spec.alert_on_label[0]) == spec.alert_on_label[1]:
        return True
    label_ok = spec.alert_label_match is None or label_dict.get(spec.alert_label_match[0]) == spec.alert_label_match[1]
    threshold_ok = spec.alert_threshold is not None and value >= spec.alert_threshold
    return bool(label_ok and threshold_ok)


@dataclass(frozen=True, slots=True)
class ObservabilityRecord:
    """Validated, strictly redacted §6 telemetry record."""

    signal_name: str
    metric_type: str
    value: int
    labels: tuple[tuple[str, str], ...]
    observed_at_utc: str
    alert_triggered: bool
    alert_policy: str

    def __post_init__(self) -> None:
        validate_observability_record(self)

    def to_dict(self) -> dict[str, Any]:
        return {
            "signal_name": self.signal_name,
            "metric_type": self.metric_type,
            "value": self.value,
            "labels": {k: v for k, v in self.labels},
            "observed_at_utc": self.observed_at_utc,
            "alert_triggered": self.alert_triggered,
            "alert_policy": self.alert_policy,
        }

    def canonical_json(self) -> bytes:
        return canonicalize_jcs(self.to_dict())


@runtime_checkable
class ObservabilitySinkPort(Protocol):
    """Port receiving already-validated, redacted §6 telemetry records."""

    def emit(self, record: ObservabilityRecord) -> None: ...


class InMemoryRedactedSink:
    """NON-PRODUCTION in-memory sink enforcing redaction on every record."""

    def __init__(self) -> None:
        self._records: list[ObservabilityRecord] = []

    def emit(self, record: ObservabilityRecord) -> None:
        validate_observability_record(record)
        self._records.append(record)

    def records(self) -> tuple[ObservabilityRecord, ...]:
        return tuple(self._records)

    def alerts(self) -> tuple[ObservabilityRecord, ...]:
        return tuple(r for r in self._records if r.alert_triggered)

    def canonical_json(self) -> bytes:
        return canonicalize_jcs([r.to_dict() for r in self._records])


def _check_clean_text(text: Any, *, field_name: str) -> str:
    if type(text) is not str or not text or text != text.strip():
        raise RedactionViolationError(f"runtime_ops.obs: invalid text {field_name}")
    lower = text.lower()
    if any(sub in lower for sub in _SENSITIVE_SUBSTRINGS):
        raise RedactionViolationError(f"runtime_ops.obs: sensitive substring rejected in {field_name}")
    return text


def _validate_redacted_timestamp(value: Any, *, field_name: str) -> str:
    try:
        return validate_envelope_timestamp_utc(value, field_name=field_name)
    except ClosedValidationError:
        raise RedactionViolationError(f"runtime_ops.obs: invalid timestamp {field_name}") from None


def _validate_labels(spec: SignalSpec, labels: Any) -> dict[str, str]:
    if type(labels) is not tuple:
        raise RedactionViolationError("runtime_ops.obs: labels must be an immutable tuple")
    for entry in labels:
        if type(entry) is not tuple or len(entry) != 2 or type(entry[0]) is not str or type(entry[1]) is not str:
            raise RedactionViolationError("runtime_ops.obs: label entries must be (str, str) tuples")
    if tuple(sorted(labels)) != labels:
        raise RedactionViolationError("runtime_ops.obs: labels must be sorted")
    label_dict = dict(labels)
    if len(label_dict) != len(labels) or set(label_dict) != set(spec.allowed_labels):
        raise RedactionViolationError("runtime_ops.obs: label keys mismatch allowlist")
    for key, val in labels:
        _check_clean_text(key, field_name="label_key")
        if key.lower() in _FORBIDDEN_LABEL_KEYS:
            raise RedactionViolationError("runtime_ops.obs: forbidden sensitive label key")
        _check_clean_text(val, field_name="label_value")
        if val not in spec.allowed_labels[key]:
            raise RedactionViolationError("runtime_ops.obs: label value outside allowlist")
    return label_dict


def validate_observability_record(record: ObservabilityRecord) -> ObservabilityRecord:
    """Reject any non-allowlisted signal, label, non-JCS-safe value, or forged alert flag."""
    if not isinstance(record, ObservabilityRecord):
        raise RedactionViolationError("runtime_ops.obs: ObservabilityRecord required")
    spec = SIGNAL_CATALOG.get(record.signal_name)
    if spec is None or record.metric_type != spec.metric_type or record.alert_policy != spec.alert_policy:
        raise RedactionViolationError("runtime_ops.obs: unknown or mismatched signal spec")
    if type(record.value) is not int or not (0 <= record.value <= MAX_JCS_SAFE_INT):
        raise RedactionViolationError("runtime_ops.obs: JCS-safe non-negative int value required")
    _validate_redacted_timestamp(record.observed_at_utc, field_name="obs.observed_at_utc")
    label_dict = _validate_labels(spec, record.labels)
    if type(record.alert_triggered) is not bool:
        raise RedactionViolationError("runtime_ops.obs: alert_triggered must be bool")
    if record.alert_triggered is not _compute_alert_triggered(spec, record.value, label_dict):
        raise RedactionViolationError("runtime_ops.obs: alert_triggered mismatches policy")
    return record


def emit_runtime_signal(
    sink: ObservabilitySinkPort,
    *,
    signal_name: str,
    value: int,
    labels: Mapping[str, str],
    observed_at_utc: str,
) -> ObservabilityRecord:
    """Validate against ``SIGNAL_CATALOG``, compute §6 alert flag, and emit into ``sink``."""
    if not isinstance(sink, ObservabilitySinkPort):
        raise ClosedValidationError("runtime_ops.obs: ObservabilitySinkPort required")
    spec = SIGNAL_CATALOG.get(signal_name)
    if spec is None:
        raise RedactionViolationError("runtime_ops.obs: unknown signal_name")
    if not isinstance(labels, Mapping):
        raise RedactionViolationError("runtime_ops.obs: labels mapping required")
    for key, val in labels.items():
        if type(key) is not str or key.lower() in _FORBIDDEN_LABEL_KEYS:
            raise RedactionViolationError("runtime_ops.obs: forbidden sensitive label key")
        _check_clean_text(val, field_name="label_value")
    if type(value) is not int or not (0 <= value <= MAX_JCS_SAFE_INT):
        raise RedactionViolationError("runtime_ops.obs: JCS-safe non-negative int value required")
    label_dict = dict(labels)
    ordered_labels = tuple(sorted((k, v) for k, v in label_dict.items()))
    record = ObservabilityRecord(
        signal_name=signal_name,
        metric_type=spec.metric_type,
        value=value,
        labels=ordered_labels,
        observed_at_utc=observed_at_utc,
        alert_triggered=_compute_alert_triggered(spec, value, label_dict),
        alert_policy=spec.alert_policy,
    )
    try:
        sink.emit(record)
    except (ClosedValidationError, RuntimeOpsError):
        raise
    except Exception:  # noqa: BLE001 - redact external sink errors
        raise RuntimeOpsError("runtime_ops.obs: sink_unavailable") from None
    return record


def make_tx_retryable_failure_observer(
    sink: ObservabilitySinkPort, *, observed_at_utc: Callable[[], str],
) -> Callable[[str, str], ObservabilityRecord]:
    """Build the ``(runtime_kind, sqlstate)`` hook injected as ``retryable_failure_observer``.

    Each ``40001``/``40P01`` abort emits ``tx_retryable_failure_total`` with the running total of its label
    pair in this observer. ``observed_at_utc`` is an injected clock reading used only as telemetry metadata.
    Like the ledgers, use one observer per thread. The hook only counts: nothing is ever retried here.
    """
    if not isinstance(sink, ObservabilitySinkPort):
        raise ClosedValidationError("runtime_ops.obs: ObservabilitySinkPort required")
    if not callable(observed_at_utc):
        raise ClosedValidationError("runtime_ops.obs: observed_at_utc callable required")
    totals: dict[tuple[str, str], int] = {}

    def observe(runtime_kind: str, sqlstate: str) -> ObservabilityRecord:
        total = totals.get((runtime_kind, sqlstate), 0) + 1
        totals[(runtime_kind, sqlstate)] = total
        return emit_runtime_signal(
            sink, signal_name="tx_retryable_failure_total", value=total,
            labels={"runtime_kind": runtime_kind, "sqlstate": sqlstate}, observed_at_utc=observed_at_utc(),
        )

    return observe


def _query_pg_observability_counts(
    connect: Callable[[], Any], prov: str, cat: str,
) -> tuple[dict[str, int], int]:
    conn = _validate_autocommit_conn(connect)
    try:
        cur = conn.cursor()
        try:
            cur.execute("BEGIN READ ONLY ISOLATION LEVEL REPEATABLE READ")
            try:
                cur.execute("SET LOCAL lock_timeout = '5s'")
                cur.execute("SET LOCAL statement_timeout = '30s'")
                cur.execute("SET LOCAL search_path = pg_catalog")
                cur.execute(
                    f'SELECT state, pg_catalog.count(*)::bigint FROM "{prov}"."reservation" '  # noqa: S608
                    'GROUP BY state ORDER BY state COLLATE "C"',
                )
                counts = {str(r[0]): int(r[1]) for r in cur.fetchall()}
                cur.execute(f'SELECT pg_catalog.count(*)::bigint FROM "{cat}"."catalog_cut" WHERE state = \'intent\'')  # noqa: S608
                open_intents = int(cur.fetchone()[0])
                cur.execute("COMMIT")
                return counts, open_intents
            except BaseException:
                _quiet_rollback(cur)
                raise
        finally:
            _quiet_close(cur)
    except (ClosedValidationError, RuntimeOpsError):
        raise
    except Exception:  # noqa: BLE001 - redact driver/DSN errors
        raise RuntimeOpsError("runtime_ops.obs: storage_unavailable") from None
    finally:
        _quiet_close(conn)


def collect_pg_observability_snapshot(
    connect: Callable[[], Any],
    *,
    provider_schema: str,
    catalog_schema: str,
    observed_at_utc: str,
    sink: ObservabilitySinkPort,
) -> tuple[ObservabilityRecord, ...]:
    """Query PostgreSQL 18 reservation and catalog intent counts and emit redacted §6 signals."""
    if not isinstance(sink, ObservabilitySinkPort):
        raise ClosedValidationError("runtime_ops.obs: ObservabilitySinkPort required")
    prov = _validate_pg_ident(provider_schema)
    cat = _validate_pg_ident(catalog_schema)
    _validate_redacted_timestamp(observed_at_utc, field_name="obs.observed_at_utc")
    counts, open_intents = _query_pg_observability_counts(connect, prov, cat)
    if not set(counts) <= {"reserved", "consumed", "in_doubt"}:
        raise RedactionViolationError("runtime_ops.obs: unexpected reservation state")
    emitted = [
        emit_runtime_signal(
            sink, signal_name="reservation_state_total", value=counts.get(st, 0),
            labels={"state": st}, observed_at_utc=observed_at_utc,
        )
        for st in ("reserved", "consumed", "in_doubt")
    ]
    emitted.append(
        emit_runtime_signal(
            sink, signal_name="open_cut_intent_total", value=open_intents,
            labels={"runtime_kind": "catalog"}, observed_at_utc=observed_at_utc,
        )
    )
    return tuple(emitted)


__all__ = [
    "InMemoryRedactedSink",
    "ObservabilityRecord",
    "ObservabilitySinkPort",
    "RedactionViolationError",
    "SIGNAL_CATALOG",
    "SignalSpec",
    "collect_pg_observability_snapshot",
    "emit_runtime_signal",
    "make_tx_retryable_failure_observer",
    "validate_observability_record",
]
