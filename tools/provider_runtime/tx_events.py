"""In-transaction transition events and retryable-abort telemetry through injected callables (NON-PRODUCTION).

This package never imports the ``ledger_event`` implementation. A trusted host injects a recorder with the
signature ``(conn_or_cur, runtime_kind, event_type, entity_ref, nonce, recorded_at_utc)``; it is called with
a cursor of the OPEN ledger transaction, as its last statement before ``COMMIT``. Any recorder failure rolls
the whole transition back, so no transition commits without its event. A recorder must never commit, roll
back, open another connection or perform external I/O.

``recorded_at_utc`` is the latest *authenticated* instant known to the transition, never a wall-clock read.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any, Final

from smart_ads.contracts.jcs import MAX_JCS_SAFE_INT
from smart_ads.contracts.scalars import ClosedValidationError
from tools.provider_runtime.backends import retryable_sqlstate
from tools.provider_runtime.ports import LedgerIntegrityError

TxEventRecorder = Callable[[Any, str, str, str, str | None, str], Any]
RetryableFailureObserver = Callable[[str, str], Any]
"""Receives ``(runtime_kind, sqlstate)`` only; driver text never reaches it."""

KIND_PROVIDER: Final[str] = "provider"
KIND_QUARANTINE: Final[str] = "quarantine"
_US_PER_DAY: Final[int] = 86_400_000_000
_SENSITIVE_REF_MARKERS: Final[tuple[str, ...]] = ("postgres://", "postgresql://", "password=", "secret=", "token=")


class TxEventRecorderError(LedgerIntegrityError):
    """The injected recorder failed; the transition was rolled back. ``sqlstate`` is set only if retryable."""

    def __init__(self, sqlstate: str | None = None) -> None:
        self.sqlstate = sqlstate
        super().__init__("reservation_ledger: tx_event_recorder_failed")


def require_optional_callable(value: Any, *, label: str) -> Any:
    """Return ``value`` when it is ``None`` or callable; reject anything else at construction time."""
    if value is not None and not callable(value):
        raise ClosedValidationError(f"reservation_ledger.{label}: callable or None required")
    return value


def is_recordable_ref(ref: str) -> bool:
    """Mirror of the event log's reference grammar. This package never imports it; a test pins the parity."""
    if not ref or any(
        ch.isspace() or ord(ch) <= 0x1F or 0x7F <= ord(ch) <= 0x9F or 0xD800 <= ord(ch) <= 0xDFFF for ch in ref
    ):
        return False
    lower = ref.lower()
    return not any(marker in lower for marker in _SENSITIVE_REF_MARKERS)


def utc_from_micros(micros: int) -> str:
    """Format integer microseconds since the Unix epoch as canonical ``YYYY-MM-DDTHH:MM:SS.ffffffZ``."""
    if type(micros) is not int or not (0 <= micros <= MAX_JCS_SAFE_INT):
        raise ClosedValidationError("reservation_ledger: invalid event instant")
    days, rest = divmod(micros, _US_PER_DAY)
    # Proleptic Gregorian date from a day count, with years starting on 1 March (pure integer arithmetic).
    era, day_of_era = divmod(days + 719_468, 146_097)
    year_of_era = (day_of_era - day_of_era // 1_460 + day_of_era // 36_524 - day_of_era // 146_096) // 365
    day_of_year = day_of_era - (365 * year_of_era + year_of_era // 4 - year_of_era // 100)
    shifted_month = (5 * day_of_year + 2) // 153
    day = day_of_year - (153 * shifted_month + 2) // 5 + 1
    month = shifted_month + 3 if shifted_month < 10 else shifted_month - 9
    year = year_of_era + era * 400 + (1 if month <= 2 else 0)
    seconds, fraction = divmod(rest, 1_000_000)
    return (
        f"{year:04d}-{month:02d}-{day:02d}T{seconds // 3600:02d}:{seconds // 60 % 60:02d}:{seconds % 60:02d}"
        f".{fraction:06d}Z"
    )


def record_tx_event(
    cx: Any, recorder: TxEventRecorder | None, *, runtime_kind: str, event_type: str, entity_ref: str,
    nonce: str | None, recorded_at_utc: str,
) -> None:
    """Call ``recorder`` with a cursor of the open transaction behind ``cx``; no-op without a recorder."""
    if recorder is None:
        return
    cur = cx.raw_cursor()
    try:
        recorder(cur, runtime_kind, event_type, entity_ref, nonce, recorded_at_utc)
    except ClosedValidationError:
        raise
    except Exception as exc:  # noqa: BLE001 - redact driver/recorder details, keep only a retryable SQLSTATE
        raise TxEventRecorderError(retryable_sqlstate(exc)) from None
    finally:
        try:
            cur.close()
        except Exception:  # noqa: BLE001 - never mask the recorder outcome
            pass


def record_reservation_event(
    cx: Any, recorder: TxEventRecorder | None, *, event_type: str, authorization_digest: str, nonce: str,
    recorded_at_us: int | None = None,
) -> None:
    """Record one transition of an existing reservation row, read back inside the same transaction."""
    if recorder is None:
        return
    row = cx.execute(
        "SELECT reservation_digest, clock_now_us, dispatch_now_us FROM reservation"
        " WHERE authorization_digest = ? AND nonce = ?",
        (authorization_digest, nonce),
    ).fetchone()
    if row is None:
        raise LedgerIntegrityError("reservation_ledger: event reservation missing")
    instants = [int(v) for v in (row[1], row[2], recorded_at_us) if v is not None]
    record_tx_event(
        cx, recorder, runtime_kind=KIND_PROVIDER, event_type=event_type, entity_ref=str(row[0]),
        nonce=nonce, recorded_at_utc=utc_from_micros(max(instants)),
    )


def notify_retryable_failure(
    observer: RetryableFailureObserver | None, runtime_kind: str, exc: BaseException,
) -> None:
    """Report a ``40001``/``40P01`` abort before redaction. Never retries and never masks ``exc``."""
    state = retryable_sqlstate(exc)
    if observer is None or state is None:
        return
    try:
        observer(runtime_kind, state)
    except Exception:  # noqa: BLE001 - telemetry must not replace the root failure
        pass


__all__ = [
    "KIND_PROVIDER",
    "KIND_QUARANTINE",
    "RetryableFailureObserver",
    "TxEventRecorder",
    "TxEventRecorderError",
    "is_recordable_ref",
    "notify_retryable_failure",
    "record_reservation_event",
    "record_tx_event",
    "require_optional_callable",
    "utc_from_micros",
]
