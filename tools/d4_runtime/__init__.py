"""Non-production PostgreSQL ProtectedRuntime adapter for D4 (outside the wheel).

Standard library only at import time: the database driver (psycopg, psycopg2, ...) is never
imported here; callers inject a connection factory. See RUNBOOK.md.
"""
from tools.d4_runtime.errors import (
    NOT_INSTALLED,
    NotInstalled,
    NotInstalledError,
    ProtectedRuntimeError,
    RuntimeUnavailableError,
)
from tools.d4_runtime.registers import PostgresRegisters, RegisterRow
from tools.d4_runtime.runtime import (
    AUTHORITY_MODE,
    PostgresProtectedRuntime,
    open_protected_runtime,
)

__all__ = [
    "AUTHORITY_MODE", "NOT_INSTALLED", "NotInstalled", "NotInstalledError",
    "PostgresProtectedRuntime", "PostgresRegisters", "ProtectedRuntimeError", "RegisterRow",
    "RuntimeUnavailableError", "open_protected_runtime",
]
