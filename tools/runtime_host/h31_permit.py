"""NON-PRODUCTION. One-shot H3.1 supervisor permit issuer for disposable PostgreSQL 18 only."""
from __future__ import annotations

import hmac
import json
import math
import threading
import time
from collections.abc import Callable
from multiprocessing import BufferTooShort
from typing import Any, Final

from tools.readiness_ops import postgres_fence as fence, private_managed, private_roles
from tools.readiness_ops.ceremony_identity import _digest

PROTOCOL_VERSION: Final[int] = 1
MAX_FRAME_BYTES: Final[int] = 16_384
MAX_REPLY_BYTES: Final[int] = 256
DEFAULT_TIMEOUT_S: Final[float] = 5.0
MAX_TIMEOUT_S: Final[float] = 30.0
_PG18_MAJOR: Final[int] = 18
_ACTIVE_STATES: Final[frozenset[str]] = frozenset({"idle in transaction", "active"})
_REQUEST_KEYS: Final[frozenset[str]] = frozenset({"v", "tx", "schema", "receipt_digest", "payload"})
_REQUIRED_FIELDS: Final[tuple[str, ...]] = ("ceremony", "admission", "identity", "fingerprint", "published")
_MESSAGES: Final[dict[str, str]] = {
    "denied": "permit denied",
    "unconfirmed": "permit recorded without acknowledgement",
    "invalid": "invalid request",
    "tamper": "tamper detected",
    "session": "session mismatch",
    "replay": "replay refused",
    "timeout": "permit timeout",
}
_BROKER_ACTIVITY_SQL: Final[str] = (
    "SELECT pg_catalog.current_setting('server_version_num')::int / 10000, a.state, a.backend_xid::text, "
    "CASE WHEN a.backend_xid::text = %s THEN pg_catalog.pg_xact_status(%s::xid8) END "
    "FROM pg_catalog.pg_stat_activity a WHERE a.pid = %s AND a.datname = pg_catalog.current_database() "
    "AND a.usename = %s AND a.backend_type = 'client backend'"
)
_SET_TIMEOUTS_SQL: Final[str] = (
    "SELECT pg_catalog.set_config('statement_timeout', %s, true), pg_catalog.set_config('lock_timeout', %s, true)"
)


class PermitError(private_managed.PrivateManagedError):
    """Fail-closed H3.1 permit error exposing only closed-set static reason codes."""

    def __init__(self, code: str = "denied") -> None:
        self.code = code if code in _MESSAGES else "denied"
        super().__init__(_MESSAGES[self.code])


def _reject_const(_: str) -> Any:
    raise PermitError("invalid")


def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise PermitError("invalid")
        obj[key] = val
    return obj


def _nonempty_ascii(val: Any, max_len: int = 512) -> bool:
    return (
        type(val) is str and 1 <= len(val) <= max_len and val.isascii()
        and val.strip() == val and all(32 <= ord(c) < 127 for c in val)
    )


def _validate_timeout(timeout_s: Any) -> float:
    if type(timeout_s) not in (int, float) or not math.isfinite(timeout_s) or not (0 < timeout_s <= MAX_TIMEOUT_S):
        raise PermitError("invalid")
    return float(timeout_s)


def _validate_pipe(conn: Any) -> None:
    if not all(callable(getattr(conn, m, None)) for m in ("poll", "recv_bytes", "send_bytes")):
        raise PermitError("invalid")


def _validate_tx(tx: Any) -> tuple[str, str]:
    if type(tx) is not str or not (1 <= len(tx) <= 20) or not (tx.isascii() and tx.isdigit()):
        raise PermitError("invalid")
    num = int(tx)
    low32 = num & 0xFFFFFFFF
    if tx != str(num) or num < 3 or num >= (1 << 64) or low32 < 3:
        raise PermitError("invalid")
    return tx, str(low32)


def _encode_json(obj: Any, *, max_bytes: int) -> bytes:
    try:
        raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        raise PermitError("invalid") from None
    if len(raw) > max_bytes:
        raise PermitError("invalid")
    return raw


def _decode_json(raw: bytes, *, max_bytes: int) -> dict[str, Any]:
    if type(raw) is not bytes or not (1 <= len(raw) <= max_bytes):
        raise PermitError("invalid")
    try:
        obj = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_no_dups, parse_constant=_reject_const)
    except PermitError:
        raise
    except (ValueError, RecursionError):
        raise PermitError("invalid") from None
    if type(obj) is not dict:
        raise PermitError("invalid")
    return obj


def _validate_payload(payload: Any) -> tuple[bytes, dict[str, Any]]:
    if type(payload) is not dict:
        raise PermitError("invalid")
    raw = _encode_json(payload, max_bytes=MAX_FRAME_BYTES)
    cloned = _decode_json(raw, max_bytes=MAX_FRAME_BYTES)
    result = cloned.get("result")
    if (
        type(result) is not dict
        or not _nonempty_ascii(result.get("content_digest"))
        or not all(_nonempty_ascii(cloned.get(k)) for k in _REQUIRED_FIELDS)
    ):
        raise PermitError("invalid")
    return raw, cloned


def _send_reply(conn: Any, ok: bool, code: str = "") -> None:
    body: dict[str, Any] = (
        {"v": PROTOCOL_VERSION, "ok": True}
        if ok else {"v": PROTOCOL_VERSION, "ok": False, "code": code if code in _MESSAGES else "denied"}
    )
    conn.send_bytes(_encode_json(body, max_bytes=MAX_REPLY_BYTES))


class PermitIssuer:
    """One-shot supervisor permit issuer for a single disposable PG18 broker transaction. Never retries."""

    def __init__(
        self, *, owner: Callable[[], Any], schema: str, broker_pid: int, receipt_digest: str,
        expected_payload: dict[str, Any], timeout_s: float = DEFAULT_TIMEOUT_S,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if (
            not callable(owner) or not callable(monotonic) or not _nonempty_ascii(schema, 128)
            or not schema.startswith("provider_test_") or type(broker_pid) is not int
            or broker_pid <= 0 or not _nonempty_ascii(receipt_digest, 256)
        ):
            raise PermitError("invalid")
        try:
            roles = private_managed.role_names(schema)
        except Exception:
            raise PermitError("invalid") from None
        raw_payload, cloned = _validate_payload(expected_payload)
        self._owner, self._schema, self._broker_role = owner, schema, roles["broker"]
        self._broker_pid, self._receipt_digest = broker_pid, receipt_digest
        self._payload, self._payload_canonical, self._payload_digest = cloned, raw_payload, _digest(cloned)
        self._monotonic = monotonic
        self._deadline = monotonic() + _validate_timeout(timeout_s)
        self._lock, self._consumed = threading.Lock(), False

    @property
    def consumed(self) -> bool:
        return self._consumed

    def __repr__(self) -> str:
        return f"PermitIssuer(consumed={self._consumed})"

    def _remaining(self) -> float:
        return self._deadline - self._monotonic()

    def _claim(self) -> float:
        with self._lock:
            if self._consumed:
                raise PermitError("replay")
            self._consumed = True
        if (rem := self._remaining()) <= 0:
            raise PermitError("timeout")
        return rem

    def _issue_claimed(self, tx: str, schema: str, receipt_digest: str, payload: dict[str, Any]) -> None:
        tx_str, expected_xid = _validate_tx(tx)
        if not _nonempty_ascii(schema, 128) or not _nonempty_ascii(receipt_digest, 256) or type(payload) is not dict:
            raise PermitError("invalid")
        incoming_raw = _encode_json(payload, max_bytes=MAX_FRAME_BYTES)
        if not (
            hmac.compare_digest(schema, self._schema)
            and hmac.compare_digest(receipt_digest, self._receipt_digest)
            and hmac.compare_digest(incoming_raw, self._payload_canonical)
            and hmac.compare_digest(_digest(payload), self._payload_digest)
        ):
            raise PermitError("tamper")
        if self._remaining() <= 0:
            raise PermitError("timeout")

        def insert(other: Any) -> None:
            if (rem := self._remaining()) <= 0:
                raise PermitError("timeout")
            ms = f"{max(1, int(rem * 1000))}ms"
            other.execute(_SET_TIMEOUTS_SQL, (ms, ms))
            if private_roles._target(other) != self._schema:
                raise PermitError("session")
            other.execute(_BROKER_ACTIVITY_SQL, (expected_xid, tx_str, self._broker_pid, self._broker_role))
            rows = other.fetchall()
            if len(rows) != 1:
                raise PermitError("session")
            major, state, backend_xid, xact_status = rows[0]
            if (
                major != _PG18_MAJOR or state not in _ACTIVE_STATES
                or backend_xid != expected_xid or xact_status != "in progress"
            ):
                raise PermitError("session")
            if self._remaining() <= 0:
                raise PermitError("timeout")
            other.execute(
                f"INSERT INTO {self._schema}.publication_permit VALUES (%s::xid8,%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    tx_str, self._receipt_digest, self._payload["ceremony"],
                    "publication:" + self._payload["admission"], self._payload_digest,
                    self._payload["identity"], self._payload["result"]["content_digest"],
                    self._payload["fingerprint"], self._payload["published"],
                ),
            )

        try:
            fence._run_tx(self._owner, insert)
        except PermitError:
            raise
        except Exception as exc:
            if isinstance(exc, TimeoutError) or getattr(exc, "sqlstate", None) in ("57014", "55P03") or self._remaining() <= 0:
                raise PermitError("timeout") from None
            raise PermitError("denied") from None

    def issue(self, tx: str, schema: str, receipt_digest: str, payload: dict[str, Any]) -> None:
        self._claim()
        self._issue_claimed(tx, schema, receipt_digest, payload)

    __call__ = issue

    def serve_once(self, conn: Any) -> None:
        _validate_pipe(conn)
        try:
            remaining = self._claim()
            if not conn.poll(remaining):
                raise PermitError("timeout")
            try:
                raw = conn.recv_bytes(MAX_FRAME_BYTES)
            except EOFError:
                raise PermitError("denied") from None
            except (OSError, BufferTooShort):
                raise PermitError("invalid") from None
            req = _decode_json(raw, max_bytes=MAX_FRAME_BYTES)
            if set(req) != _REQUEST_KEYS or type(req["v"]) is not int or req["v"] != PROTOCOL_VERSION:
                raise PermitError("invalid")
            self._issue_claimed(req["tx"], req["schema"], req["receipt_digest"], req["payload"])
        except PermitError as exc:
            try:
                _send_reply(conn, False, exc.code)
            except OSError:
                pass
            raise
        try:
            _send_reply(conn, True)
        except OSError:
            raise PermitError("unconfirmed") from None


def pipe_issuer(
    conn: Any, *, timeout_s: float = DEFAULT_TIMEOUT_S, monotonic: Callable[[], float] = time.monotonic,
) -> Callable[[str, str, str, dict[str, Any]], None]:
    """Publisher-side one-shot callback over Pipe using strict bounded JSON bytes; holds no owner or DSN."""
    _validate_pipe(conn)
    if not callable(monotonic):
        raise PermitError("invalid")
    limit, lock, used = _validate_timeout(timeout_s), threading.Lock(), False

    def issue(tx: str, schema: str, receipt_digest: str, payload: dict[str, Any]) -> None:
        nonlocal used
        with lock:
            if used:
                raise PermitError("replay")
            used = True
        tx_str, _ = _validate_tx(tx)
        if not _nonempty_ascii(schema, 128) or not _nonempty_ascii(receipt_digest, 256) or type(payload) is not dict:
            raise PermitError("invalid")
        frame = _encode_json(
            {"v": PROTOCOL_VERSION, "tx": tx_str, "schema": schema, "receipt_digest": receipt_digest, "payload": payload},
            max_bytes=MAX_FRAME_BYTES,
        )
        deadline = monotonic() + limit
        try:
            conn.send_bytes(frame)
        except OSError:
            raise PermitError("denied") from None
        if (rem := deadline - monotonic()) <= 0 or not conn.poll(rem):
            raise PermitError("timeout")
        try:
            raw = conn.recv_bytes(MAX_REPLY_BYTES)
        except EOFError:
            raise PermitError("denied") from None
        except (OSError, BufferTooShort):
            raise PermitError("invalid") from None
        reply = _decode_json(raw, max_bytes=MAX_REPLY_BYTES)
        if set(reply) == {"v", "ok"} and type(reply["v"]) is int and reply["v"] == PROTOCOL_VERSION and reply["ok"] is True:
            return
        if (
            set(reply) == {"v", "ok", "code"} and type(reply["v"]) is int and reply["v"] == PROTOCOL_VERSION
            and reply["ok"] is False and type(reply["code"]) is str and reply["code"] in _MESSAGES
        ):
            raise PermitError(reply["code"])
        raise PermitError("denied")

    return issue
