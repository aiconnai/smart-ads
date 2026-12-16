"""NON-PRODUCTION direct PostgreSQL connection composition, effect_authorized: false."""
from __future__ import annotations

from collections.abc import Callable
from enum import Enum
import ipaddress
import os
import re
from typing import Any
from urllib.parse import unquote, urlsplit


class DirectPostgresError(ValueError):
    """A redacted connection policy or startup failure."""


class Profile(Enum):
    D4 = "d4"
    LEDGER = "ledger"


_URI_SCHEMES = ("postgresql://", "postgres://")
_PARAMETERS = frozenset({
    "host", "hostaddr", "port", "user", "password", "dbname", "sslmode",
    "sslrootcert", "sslcert", "sslkey", "passfile", "application_name",
    "connect_timeout", "target_session_attrs", "channel_binding",
})
_KEY = re.compile(r"([a-z][a-z0-9_]*)[ \t]*=[ \t]*")
_DNS = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,252}")
_PERCENT_ERROR = re.compile(r"%(?![0-9a-fA-F]{2})")


def _insert(params: dict[str, str], key: str, value: str) -> None:
    if key in params or key not in _PARAMETERS or not value:
        raise ValueError
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError
    params[key] = value


def _decode(value: str) -> str:
    if _PERCENT_ERROR.search(value):
        raise ValueError
    return unquote(value, errors="strict")


def _parse_uri(dsn: str) -> dict[str, str]:
    if "#" in dsn or any(char.isspace() for char in dsn):
        raise ValueError
    uri = urlsplit(dsn)
    authority = uri.netloc.rsplit("@", 1)
    params: dict[str, str] = {}
    if len(authority) == 2:
        userinfo = authority[0].split(":", 1)
        _insert(params, "user", _decode(userinfo[0]))
        if len(userinfo) == 2:
            if "@" in userinfo[1]:
                raise ValueError
            _insert(params, "password", _decode(userinfo[1]))
    host_port = authority[-1]
    if host_port:
        if host_port.startswith("["):
            host, sep, port = host_port[1:].partition("]")
            if not sep or (port and not port.startswith(":")):
                raise ValueError
            port = port[1:] if port else None
        else:
            host, sep, port = host_port.partition(":")
            port = port if sep else None
        _insert(params, "host", _decode(host))
        if port is not None:
            _insert(params, "port", _decode(port))
    if uri.path not in {"", "/"}:
        _insert(params, "dbname", _decode(uri.path[1:]))
    if uri.query:
        for item in uri.query.split("&"):
            key, sep, value = item.partition("=")
            if not sep:
                raise ValueError
            _insert(params, _decode(key), _decode(value))
    return params


def _parse_keywords(dsn: str) -> dict[str, str]:
    params: dict[str, str] = {}
    i = 0
    while i < len(dsn):
        if dsn[i] in " \t":
            i += 1
            continue
        match = _KEY.match(dsn, i)
        if match is None:
            raise ValueError
        i = match.end()
        quoted = i < len(dsn) and dsn[i] == "'"
        i += int(quoted)
        value: list[str] = []
        while i < len(dsn) and (quoted or dsn[i] not in " \t"):
            char = dsn[i]
            i += 1
            if char == "'" and quoted:
                quoted = False
                if i < len(dsn) and dsn[i] not in " \t":
                    raise ValueError
                break
            if char == "\\":
                if i == len(dsn):
                    raise ValueError
                char = dsn[i]
                i += 1
            value.append(char)
        if quoted:
            raise ValueError
        _insert(params, match[1], "".join(value))
    return params


def _host_is_loopback(host: str) -> bool:
    lowered = host.lower()
    if "," in host or "-pooler" in lowered or "pooler" in lowered.strip(".").split("."):
        raise ValueError
    if host.startswith("/"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if not _DNS.fullmatch(host):
            raise ValueError from None
        return lowered == "localhost"
    return str(address) in {"127.0.0.1", "::1"}


def _timeout(value: int, *, maximum: int) -> int:
    if type(value) is not int or not (1 <= value <= maximum):
        raise ValueError
    return value


def _settings(
    dsn: str, *, allow_insecure_loopback_for_tests: bool,
    connect_timeout: int, lock_timeout_ms: int, statement_timeout_ms: int,
) -> dict[str, str | int]:
    if type(dsn) is not str or not 0 < len(dsn) <= 16_384:
        raise ValueError
    if any((ord(c) < 32 and c != "\t") or ord(c) == 127 for c in dsn):
        raise ValueError
    if type(allow_insecure_loopback_for_tests) is not bool:
        raise ValueError
    parsed = _parse_uri(dsn) if dsn.startswith(_URI_SCHEMES) else _parse_keywords(dsn)
    host = parsed["host"]
    loopback = _host_is_loopback(host)
    if "hostaddr" in parsed:
        addr = parsed["hostaddr"]
        # A routing address must bind to the same literal as the validated host.
        _host_is_loopback(addr)
        if ipaddress.ip_address(addr) != ipaddress.ip_address(host):
            raise ValueError
    allow_plain = allow_insecure_loopback_for_tests and loopback
    if host.startswith("/") and not allow_plain:
        raise ValueError
    sslmode = parsed.get("sslmode", "disable" if allow_plain else "verify-full")
    if sslmode not in {"require", "verify-ca", "verify-full"} and not (
        allow_plain and sslmode in {"disable", "allow", "prefer"}
    ):
        raise ValueError
    if parsed.get("target_session_attrs", "primary") not in {"primary", "read-write"}:
        raise ValueError
    if "channel_binding" in parsed and (
        parsed["channel_binding"] != "require" or sslmode not in {"require", "verify-ca", "verify-full"}
    ):
        raise ValueError
    if "=" in parsed.get("dbname", "") or parsed.get("dbname", "").startswith(_URI_SCHEMES):
        raise ValueError
    port = parsed.get("port", "5432")
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ValueError
    connect_seconds = _timeout(connect_timeout, maximum=60)
    if "connect_timeout" in parsed:
        supplied = parsed["connect_timeout"]
        if not re.fullmatch(r"[0-9]{1,2}", supplied):
            raise ValueError
        connect_seconds = min(connect_seconds, _timeout(int(supplied), maximum=60))
    lock = _timeout(lock_timeout_ms, maximum=60_000)
    statement = _timeout(statement_timeout_ms, maximum=600_000)
    if lock > statement:
        raise ValueError
    return {
        **parsed, "hostaddr": parsed.get("hostaddr", ""),
        "port": port, "sslmode": sslmode, "gssencmode": "disable",
        "target_session_attrs": parsed.get("target_session_attrs", "any"),
        "connect_timeout": connect_seconds,
        "options": f"-c lock_timeout={lock} -c statement_timeout={statement}",
    }


def _validated_settings(
    dsn: str, *, allow_insecure_loopback_for_tests: bool = False,
    connect_timeout: int = 5, lock_timeout_ms: int = 5_000,
    statement_timeout_ms: int = 30_000,
) -> dict[str, str | int]:
    try:
        return _settings(
            dsn, allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
            connect_timeout=connect_timeout, lock_timeout_ms=lock_timeout_ms,
            statement_timeout_ms=statement_timeout_ms,
        )
    except Exception:
        pass
    raise DirectPostgresError("postgres: invalid direct connection configuration")


def validate_dsn(dsn: str, *, allow_insecure_loopback_for_tests: bool = False) -> None:
    """Validate the explicit target and connection policy without loading a driver."""
    _validated_settings(dsn, allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests)


def build_connection_factory(
    dsn: str, *, profile: Profile, connect: Callable[..., Any],
    allow_insecure_loopback_for_tests: bool = False, verify_primary: bool = True,
    connect_timeout: int = 5, lock_timeout_ms: int = 5_000,
    statement_timeout_ms: int = 30_000,
) -> Callable[[], Any]:
    """Build a zero-argument factory around injected psycopg 3 connect."""
    if not isinstance(profile, Profile) or not callable(connect) or type(verify_primary) is not bool:
        raise DirectPostgresError("postgres: invalid connection factory configuration")
    settings = _validated_settings(
        dsn, allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
        connect_timeout=connect_timeout, lock_timeout_ms=lock_timeout_ms,
        statement_timeout_ms=statement_timeout_ms,
    )
    if verify_primary:
        settings["target_session_attrs"] = "primary"
    autocommit = profile is Profile.LEDGER

    def open_connection() -> Any:
        if "PGSERVICE" in os.environ:
            raise DirectPostgresError("postgres: ambient service configuration forbidden")
        conn = None
        try:
            conn = connect(autocommit=autocommit, **settings)
            if conn.autocommit is not autocommit:
                raise ValueError
            if verify_primary:
                with conn.cursor() as cursor:
                    cursor.execute("SELECT pg_catalog.pg_is_in_recovery()")
                    row = cursor.fetchone()
                if row is None or len(row) != 1 or row[0] is not False:
                    raise ValueError
                if not autocommit:
                    conn.rollback()
            return conn
        except Exception:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        raise DirectPostgresError("postgres: direct connection or primary verification failed")

    return open_connection
