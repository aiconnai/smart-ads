"""Redacted errors and the NOT_INSTALLED sentinel for the PostgreSQL D4 adapter.

NON-PRODUCTION. Messages are fixed strings: database error text, DSNs, driver
messages and credentials are never copied into an exception that reaches a caller.
"""
from __future__ import annotations

from typing import Any, Final


class ProtectedRuntimeError(ValueError):
    """Fail-closed adapter error carrying a fixed, redacted message."""


class NotInstalledError(ProtectedRuntimeError):
    """Pins, injected ports or the stored installation do not match."""


class RuntimeUnavailableError(ProtectedRuntimeError):
    """The protected store is unreachable, refused the request, or the outcome is unknown."""


class CommitOutcomeUnknownError(RuntimeUnavailableError):
    """COMMIT was sent but not acknowledged: the write may or may not be durable.

    Raised by every runtime transaction, including read-only ones, so the type alone does
    not say that a CAS was in flight. After a CAS, never retry blindly: classify with
    `tools.d4_runtime.readback.classify_cas_outcome`. That helper may raise this type too if
    the commit of its own read is lost; treat that as a failed read and observe again.
    """


class NotInstalled:
    """Falsy singleton returned by the factory instead of any fallback adapter."""

    _instance: "NotInstalled | None" = None

    def __new__(cls) -> "NotInstalled":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __bool__(self) -> bool:
        return False

    def __repr__(self) -> str:
        return "NOT_INSTALLED"


NOT_INSTALLED: Final[NotInstalled] = NotInstalled()

# SQLSTATE values raised by the SQL in tools/d4_runtime/sql (custom class "SA").
DOMAIN_ERRORS: Final[dict[str, str]] = {
    "SAD01": "runtime: floor rollback rejected",
    "SAD02": "runtime: floor same-epoch fork",
    "SAD03": "runtime: new floor head_digest must match authoritative head",
    "SAD04": "runtime: new floor epoch must match authoritative head epoch",
    "SAD05": "runtime: installation or register mismatch",
    "SAD06": "runtime: key-state head rollback rejected",
    "SAD07": "runtime: key-state head same-epoch fork",
    "SAD08": "runtime: protected state regression or immutable field change rejected",
}


def sqlstate_of(exc: BaseException) -> str | None:
    """Return the SQLSTATE exposed by psycopg 3 (`sqlstate`) or psycopg 2 (`pgcode`)."""
    code: Any = getattr(exc, "sqlstate", None) or getattr(exc, "pgcode", None)
    return code if isinstance(code, str) else None


def translate_db_error(exc: Exception) -> ProtectedRuntimeError:
    """Map any driver exception to a redacted `ProtectedRuntimeError`."""
    code = sqlstate_of(exc)
    if code in DOMAIN_ERRORS:
        return ProtectedRuntimeError(DOMAIN_ERRORS[code])
    return RuntimeUnavailableError(
        f"runtime: protected store unavailable or rejected the request "
        f"({type(exc).__name__}, sqlstate={code or 'none'})"
    )
