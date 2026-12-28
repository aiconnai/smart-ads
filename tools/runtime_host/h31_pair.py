"""NON-PRODUCTION. Offline Smart Ads H3.1 synthetic transport-rehearsal comparator.

Spawns two isolated stdlib-only local subprocesses (one for candidate, one for
reference) with strictly separated inputs and minimal environment. Fails closed
on any malformed, partial, inconsistent, or timed-out input/worker result and
never authorizes operational effects, retries, or release.
"""

from __future__ import annotations

from dataclasses import dataclass
import datetime
import decimal
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any

RESULT_SCHEMA = "smart_ads.h31.pair_result.v1"
CANDIDATE_SCHEMA = "smart_ads.h31.candidate.v1"
REFERENCE_SCHEMA = "smart_ads.h31.reference.v1"

FIXED_SYNTHETIC_ACCOUNT = "synthetic:h31:account"
FIXED_TIMEZONE = "UTC"
FIXED_CURRENCY = "BRL"
FIXED_GRANULARITY = "daily"
FIXED_VERSION = "h31.v1"

MAX_STDIN_BYTES = 1_048_576
MAX_WORKER_INPUT_BYTES = 524_288
MAX_WORKER_OUTPUT_BYTES = 16_384
MAX_JSON_DEPTH = 16
MAX_JSON_NODES = 100_000
MAX_ROWS = 5_000
MAX_IMPRESSIONS = 1_000_000_000
MAX_CLICKS = 1_000_000_000
MAX_SPEND_MICROS = 1_000_000_000_000_000
DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_TIMEOUT_SECONDS = 60.0

_WORKER_FLAG = "--h31-worker"
_ROLES = frozenset({"candidate", "reference"})
_ROLE_SCHEMAS: dict[str, str] = {
    "candidate": CANDIDATE_SCHEMA,
    "reference": REFERENCE_SCHEMA,
}
_MINIMAL_WORKER_ENV: dict[str, str] = {
    "TZ": "UTC",
    "LC_ALL": "C",
    "LANG": "C",
}

_ENVELOPE_KEYS = frozenset({"candidate", "reference"})
_CANDIDATE_KEYS = frozenset(
    {
        "schema",
        "version",
        "account_id",
        "utc_day",
        "timezone",
        "currency",
        "granularity",
        "rows",
    }
)
_CANDIDATE_ROW_KEYS = frozenset(
    {"row_key", "impressions", "clicks", "spend_brl_micros"}
)
_REFERENCE_KEYS = frozenset(
    {
        "schema",
        "contract_version",
        "synthetic_account",
        "report_utc_day",
        "report_timezone",
        "currency_code",
        "report_granularity",
        "records",
    }
)
_REFERENCE_RECORD_KEYS = frozenset({"key", "metrics"})
_REFERENCE_METRICS_KEYS = frozenset({"impressions", "clicks", "spend_brl"})

_WORKER_OK_KEYS = frozenset(
    {
        "ok",
        "role",
        "schema",
        "row_count",
        "source_sha256",
        "metadata_sha256",
        "row_keys_sha256",
        "metrics_sha256",
        "canonical_sha256",
    }
)
_WORKER_ERR_KEYS = frozenset({"ok", "role", "reason_code"})

_ALLOWED_WORKER_REASONS = frozenset(
    {
        "WORKER_NOT_ISOLATED",
        "INVALID_WORKER_ROLE",
        "EMPTY_INPUT",
        "INPUT_TOO_LARGE",
        "INVALID_INPUT_STREAM",
        "INVALID_UTF8",
        "INVALID_JSON",
        "DUPLICATE_JSON_KEY",
        "FLOAT_NOT_ALLOWED",
        "NON_FINITE_NUMBER_NOT_ALLOWED",
        "NESTING_TOO_DEEP",
        "TOO_MANY_JSON_NODES",
        "CIRCULAR_REFERENCE",
        "INVALID_KEY_TYPE",
        "UNSUPPORTED_TYPE",
        "INTEGER_OUT_OF_RANGE",
        "INVALID_CANDIDATE_KEYS",
        "INVALID_REFERENCE_KEYS",
        "INVALID_SCHEMA",
        "INVALID_VERSION",
        "INVALID_ACCOUNT",
        "INVALID_UTC_DAY",
        "INVALID_TIMEZONE",
        "INVALID_CURRENCY",
        "INVALID_GRANULARITY",
        "EMPTY_OR_INVALID_ROWS",
        "TOO_MANY_ROWS",
        "INVALID_ROW_KEYS",
        "INVALID_RECORD_KEYS",
        "INVALID_METRICS_KEYS",
        "INVALID_ROW_KEY",
        "DUPLICATE_ROW_KEY",
        "INVALID_INTEGER",
        "IMPRESSIONS_OUT_OF_RANGE",
        "CLICKS_OUT_OF_RANGE",
        "SPEND_OUT_OF_RANGE",
        "INVALID_DECIMAL_STRING",
        "WORKER_INTERNAL_ERROR",
    }
)

_UTC_DAY_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}\Z", re.ASCII)
_ROW_KEY_RE = re.compile(r"\A[A-Za-z0-9:._-]{1,128}\Z", re.ASCII)
_BRL_DECIMAL_RE = re.compile(
    r"\A(?:0|[1-9][0-9]{0,11})(?:\.[0-9]{1,6})?\Z", re.ASCII
)
_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_MICROS_PER_BRL = decimal.Decimal(1_000_000)
_UNSET = object()


class _ValidationError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class _WorkerOutcome:
    status: str
    reason_code: str
    row_count: int | None = None
    source_sha256: str | None = None
    metadata_sha256: str | None = None
    row_keys_sha256: str | None = None
    metrics_sha256: str | None = None
    canonical_sha256: str | None = None


_SKIPPED_WORKER = _WorkerOutcome(status="SKIPPED", reason_code="NOT_RUN")


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_json(domain: str, payload: Any) -> str:
    return _sha256_hex(_canonical_json_bytes({"domain": domain, "payload": payload}))


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _ValidationError("DUPLICATE_JSON_KEY")
        out[key] = value
    return out


def _reject_float(_raw: str) -> Any:
    raise _ValidationError("FLOAT_NOT_ALLOWED")


def _reject_constant(_raw: str) -> Any:
    raise _ValidationError("NON_FINITE_NUMBER_NOT_ALLOWED")


def _validate_json_tree(root: Any) -> None:
    active: set[int] = set()
    nodes = 0

    def _walk(obj: Any, depth: int) -> None:
        nonlocal nodes
        if depth > MAX_JSON_DEPTH:
            raise _ValidationError("NESTING_TOO_DEEP")
        nodes += 1
        if nodes > MAX_JSON_NODES:
            raise _ValidationError("TOO_MANY_JSON_NODES")
        t = type(obj)
        if t is dict:
            oid = id(obj)
            if oid in active:
                raise _ValidationError("CIRCULAR_REFERENCE")
            active.add(oid)
            try:
                for key, val in obj.items():
                    if type(key) is not str:
                        raise _ValidationError("INVALID_KEY_TYPE")
                    _walk(val, depth + 1)
            finally:
                active.remove(oid)
        elif t is list:
            oid = id(obj)
            if oid in active:
                raise _ValidationError("CIRCULAR_REFERENCE")
            active.add(oid)
            try:
                for item in obj:
                    _walk(item, depth + 1)
            finally:
                active.remove(oid)
        elif t is int:
            if obj.bit_length() > 128:
                raise _ValidationError("INTEGER_OUT_OF_RANGE")
        elif t is float:
            raise _ValidationError("FLOAT_NOT_ALLOWED")
        elif t is str or t is bool or obj is None:
            return
        else:
            raise _ValidationError("UNSUPPORTED_TYPE")

    _walk(root, 0)


def _loads_strict(raw_bytes: bytes, *, max_bytes: int) -> Any:
    if len(raw_bytes) == 0:
        raise _ValidationError("EMPTY_INPUT")
    if len(raw_bytes) > max_bytes:
        raise _ValidationError("INPUT_TOO_LARGE")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise _ValidationError("INVALID_UTF8") from None
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_strict_object_pairs_hook,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except _ValidationError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError):
        raise _ValidationError("INVALID_JSON") from None
    _validate_json_tree(parsed)
    return parsed


def _read_bounded_stream(stream: Any, max_bytes: int) -> bytes:
    if stream is None:
        raise _ValidationError("MISSING_INPUT")
    buf = getattr(stream, "buffer", None)
    if buf is not None:
        raw = buf.read(max_bytes + 1)
        if type(raw) is not bytes:
            raise _ValidationError("INVALID_INPUT_STREAM")
    else:
        chunk = stream.read(max_bytes + 1)
        if type(chunk) is bytes:
            raw = chunk
        elif type(chunk) is str:
            raw = chunk.encode("utf-8")
        else:
            raise _ValidationError("INVALID_INPUT_STREAM")
    if len(raw) == 0:
        raise _ValidationError("EMPTY_INPUT")
    if len(raw) > max_bytes:
        raise _ValidationError("INPUT_TOO_LARGE")
    return raw


def _validate_exact_str(value: Any, expected: str, error_code: str) -> str:
    if type(value) is not str or value != expected:
        raise _ValidationError(error_code)
    return value


def _validate_utc_day(value: Any) -> str:
    if type(value) is not str or not _UTC_DAY_RE.fullmatch(value):
        raise _ValidationError("INVALID_UTC_DAY")
    try:
        parsed = datetime.date.fromisoformat(value)
    except ValueError:
        raise _ValidationError("INVALID_UTC_DAY") from None
    if parsed.year < 2000 or parsed.year > 2100:
        raise _ValidationError("INVALID_UTC_DAY")
    return value


def _validate_row_key(value: Any) -> str:
    if type(value) is not str or not _ROW_KEY_RE.fullmatch(value):
        raise _ValidationError("INVALID_ROW_KEY")
    return value


def _validate_bounded_int(value: Any, max_val: int, range_code: str) -> int:
    if type(value) is not int:
        raise _ValidationError("INVALID_INTEGER")
    if value < 0 or value > max_val:
        raise _ValidationError(range_code)
    return value


def _parse_brl_decimal_to_micros(value: Any) -> int:
    if type(value) is not str or not _BRL_DECIMAL_RE.fullmatch(value):
        raise _ValidationError("INVALID_DECIMAL_STRING")
    whole, _, frac = value.partition(".")
    micros = int(whole) * 1_000_000 + int(frac.ljust(6, "0"))
    try:
        if decimal.Decimal(value) * _MICROS_PER_BRL != decimal.Decimal(micros):
            raise _ValidationError("INVALID_DECIMAL_STRING")
    except decimal.DecimalException:
        raise _ValidationError("INVALID_DECIMAL_STRING") from None
    if micros < 0 or micros > MAX_SPEND_MICROS:
        raise _ValidationError("SPEND_OUT_OF_RANGE")
    return micros


def _build_worker_ok_payload(
    *,
    role: str,
    schema: str,
    source_obj: dict[str, Any],
    utc_day: str,
    rows: list[tuple[str, int, int, int]],
) -> dict[str, Any]:
    rows.sort(key=lambda item: item[0])
    metadata = {
        "account": FIXED_SYNTHETIC_ACCOUNT,
        "utc_day": utc_day,
        "timezone": FIXED_TIMEZONE,
        "currency": FIXED_CURRENCY,
        "granularity": FIXED_GRANULARITY,
        "version": FIXED_VERSION,
    }
    canonical_rows = [
        {
            "row_key": row_key,
            "impressions": impressions,
            "clicks": clicks,
            "spend_brl_micros": spend_micros,
        }
        for row_key, impressions, clicks, spend_micros in rows
    ]
    return {
        "ok": True,
        "role": role,
        "schema": schema,
        "row_count": len(canonical_rows),
        "source_sha256": _sha256_json(f"smart_ads.h31.{role}_source.v1", source_obj),
        "metadata_sha256": _sha256_json("smart_ads.h31.metadata.v1", metadata),
        "row_keys_sha256": _sha256_json(
            "smart_ads.h31.row_keys.v1", [r["row_key"] for r in canonical_rows]
        ),
        "metrics_sha256": _sha256_json("smart_ads.h31.metrics.v1", canonical_rows),
        "canonical_sha256": _sha256_json(
            "smart_ads.h31.canonical.v1",
            {"metadata": metadata, "rows": canonical_rows},
        ),
    }


def _normalize_candidate(obj: Any) -> dict[str, Any]:
    if type(obj) is not dict or frozenset(obj.keys()) != _CANDIDATE_KEYS:
        raise _ValidationError("INVALID_CANDIDATE_KEYS")
    _validate_exact_str(obj["schema"], CANDIDATE_SCHEMA, "INVALID_SCHEMA")
    _validate_exact_str(obj["version"], FIXED_VERSION, "INVALID_VERSION")
    _validate_exact_str(obj["account_id"], FIXED_SYNTHETIC_ACCOUNT, "INVALID_ACCOUNT")
    utc_day = _validate_utc_day(obj["utc_day"])
    _validate_exact_str(obj["timezone"], FIXED_TIMEZONE, "INVALID_TIMEZONE")
    _validate_exact_str(obj["currency"], FIXED_CURRENCY, "INVALID_CURRENCY")
    _validate_exact_str(obj["granularity"], FIXED_GRANULARITY, "INVALID_GRANULARITY")
    rows = obj["rows"]
    if type(rows) is not list or not rows:
        raise _ValidationError("EMPTY_OR_INVALID_ROWS")
    if len(rows) > MAX_ROWS:
        raise _ValidationError("TOO_MANY_ROWS")
    seen: set[str] = set()
    normalized: list[tuple[str, int, int, int]] = []
    for row in rows:
        if type(row) is not dict or frozenset(row.keys()) != _CANDIDATE_ROW_KEYS:
            raise _ValidationError("INVALID_ROW_KEYS")
        row_key = _validate_row_key(row["row_key"])
        if row_key in seen:
            raise _ValidationError("DUPLICATE_ROW_KEY")
        seen.add(row_key)
        impressions = _validate_bounded_int(
            row["impressions"], MAX_IMPRESSIONS, "IMPRESSIONS_OUT_OF_RANGE"
        )
        clicks = _validate_bounded_int(
            row["clicks"], MAX_CLICKS, "CLICKS_OUT_OF_RANGE"
        )
        spend_micros = _validate_bounded_int(
            row["spend_brl_micros"], MAX_SPEND_MICROS, "SPEND_OUT_OF_RANGE"
        )
        normalized.append((row_key, impressions, clicks, spend_micros))
    return _build_worker_ok_payload(
        role="candidate",
        schema=CANDIDATE_SCHEMA,
        source_obj=obj,
        utc_day=utc_day,
        rows=normalized,
    )


def _normalize_reference(obj: Any) -> dict[str, Any]:
    if type(obj) is not dict or frozenset(obj.keys()) != _REFERENCE_KEYS:
        raise _ValidationError("INVALID_REFERENCE_KEYS")
    _validate_exact_str(obj["schema"], REFERENCE_SCHEMA, "INVALID_SCHEMA")
    _validate_exact_str(obj["contract_version"], FIXED_VERSION, "INVALID_VERSION")
    _validate_exact_str(
        obj["synthetic_account"], FIXED_SYNTHETIC_ACCOUNT, "INVALID_ACCOUNT"
    )
    utc_day = _validate_utc_day(obj["report_utc_day"])
    _validate_exact_str(obj["report_timezone"], FIXED_TIMEZONE, "INVALID_TIMEZONE")
    _validate_exact_str(obj["currency_code"], FIXED_CURRENCY, "INVALID_CURRENCY")
    _validate_exact_str(
        obj["report_granularity"], FIXED_GRANULARITY, "INVALID_GRANULARITY"
    )
    records = obj["records"]
    if type(records) is not list or not records:
        raise _ValidationError("EMPTY_OR_INVALID_ROWS")
    if len(records) > MAX_ROWS:
        raise _ValidationError("TOO_MANY_ROWS")
    seen: set[str] = set()
    normalized: list[tuple[str, int, int, int]] = []
    for record in records:
        if type(record) is not dict or frozenset(record.keys()) != _REFERENCE_RECORD_KEYS:
            raise _ValidationError("INVALID_RECORD_KEYS")
        row_key = _validate_row_key(record["key"])
        if row_key in seen:
            raise _ValidationError("DUPLICATE_ROW_KEY")
        seen.add(row_key)
        metrics = record["metrics"]
        if type(metrics) is not dict or frozenset(metrics.keys()) != _REFERENCE_METRICS_KEYS:
            raise _ValidationError("INVALID_METRICS_KEYS")
        impressions = _validate_bounded_int(
            metrics["impressions"], MAX_IMPRESSIONS, "IMPRESSIONS_OUT_OF_RANGE"
        )
        clicks = _validate_bounded_int(
            metrics["clicks"], MAX_CLICKS, "CLICKS_OUT_OF_RANGE"
        )
        spend_micros = _parse_brl_decimal_to_micros(metrics["spend_brl"])
        normalized.append((row_key, impressions, clicks, spend_micros))
    return _build_worker_ok_payload(
        role="reference",
        schema=REFERENCE_SCHEMA,
        source_obj=obj,
        utc_day=utc_day,
        rows=normalized,
    )


def _trusted_executable() -> Path:
    raw = sys.executable
    if type(raw) is not str or not raw:
        raise _ValidationError("UNTRUSTED_EXECUTABLE")
    exe = Path(raw)
    if not exe.is_absolute():
        raise _ValidationError("UNTRUSTED_EXECUTABLE")
    try:
        resolved = exe.resolve(strict=True)
    except OSError:
        raise _ValidationError("UNTRUSTED_EXECUTABLE") from None
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise _ValidationError("UNTRUSTED_EXECUTABLE")
    return resolved


def _trusted_script_path() -> Path:
    try:
        script = Path(__file__).resolve(strict=True)
    except OSError:
        raise _ValidationError("UNTRUSTED_SCRIPT_PATH") from None
    if not script.is_absolute() or not script.is_file() or script.name != "h31_pair.py":
        raise _ValidationError("UNTRUSTED_SCRIPT_PATH")
    return script


def _parse_worker_stdout(role: str, proc: subprocess.CompletedProcess[bytes]) -> _WorkerOutcome:
    stdout = proc.stdout if type(proc.stdout) is bytes else b""
    if len(stdout) > MAX_WORKER_OUTPUT_BYTES:
        return _WorkerOutcome(status="BLOCKED", reason_code="WORKER_OUTPUT_TOO_LARGE")
    if len(stdout) == 0:
        return _WorkerOutcome(status="BLOCKED", reason_code="WORKER_PARTIAL_OUTPUT")
    try:
        data = _loads_strict(stdout, max_bytes=MAX_WORKER_OUTPUT_BYTES)
    except _ValidationError:
        return _WorkerOutcome(status="BLOCKED", reason_code="WORKER_PARTIAL_OUTPUT")
    if type(data) is not dict or type(data.get("ok")) is not bool:
        return _WorkerOutcome(status="BLOCKED", reason_code="WORKER_INVALID_OUTPUT")
    if data["ok"] is True:
        if proc.returncode != 0:
            return _WorkerOutcome(status="BLOCKED", reason_code="WORKER_INCONSISTENT_OUTPUT")
        if frozenset(data.keys()) != _WORKER_OK_KEYS:
            return _WorkerOutcome(status="BLOCKED", reason_code="WORKER_INVALID_OUTPUT")
        if data["role"] != role or data["schema"] != _ROLE_SCHEMAS[role]:
            return _WorkerOutcome(status="BLOCKED", reason_code="WORKER_INCONSISTENT_OUTPUT")
        row_count = data["row_count"]
        if type(row_count) is not int or row_count < 1 or row_count > MAX_ROWS:
            return _WorkerOutcome(status="BLOCKED", reason_code="WORKER_INVALID_OUTPUT")
        for field in (
            "source_sha256",
            "metadata_sha256",
            "row_keys_sha256",
            "metrics_sha256",
            "canonical_sha256",
        ):
            digest = data[field]
            if type(digest) is not str or not _SHA256_RE.fullmatch(digest):
                return _WorkerOutcome(status="BLOCKED", reason_code="WORKER_INVALID_OUTPUT")
        return _WorkerOutcome(
            status="OK",
            reason_code="OK",
            row_count=row_count,
            source_sha256=data["source_sha256"],
            metadata_sha256=data["metadata_sha256"],
            row_keys_sha256=data["row_keys_sha256"],
            metrics_sha256=data["metrics_sha256"],
            canonical_sha256=data["canonical_sha256"],
        )
    if proc.returncode == 0:
        return _WorkerOutcome(status="BLOCKED", reason_code="WORKER_INCONSISTENT_OUTPUT")
    if frozenset(data.keys()) != _WORKER_ERR_KEYS:
        return _WorkerOutcome(status="BLOCKED", reason_code="WORKER_INVALID_OUTPUT")
    if data["role"] != role:
        return _WorkerOutcome(status="BLOCKED", reason_code="WORKER_INCONSISTENT_OUTPUT")
    reason = data["reason_code"]
    if type(reason) is not str or reason not in _ALLOWED_WORKER_REASONS:
        return _WorkerOutcome(status="BLOCKED", reason_code="WORKER_INVALID_OUTPUT")
    return _WorkerOutcome(status="BLOCKED", reason_code=reason)


def _run_isolated_worker(
    role: str,
    payload_bytes: bytes,
    *,
    exe: Path,
    script: Path,
    timeout_s: float,
) -> _WorkerOutcome:
    if role not in _ROLES:
        return _WorkerOutcome(status="BLOCKED", reason_code="INVALID_WORKER_ROLE")
    if len(payload_bytes) > MAX_WORKER_INPUT_BYTES:
        return _WorkerOutcome(status="BLOCKED", reason_code="INPUT_TOO_LARGE")
    cmd = [str(exe), "-I", str(script), _WORKER_FLAG, role]
    try:
        proc = subprocess.run(
            cmd,
            input=payload_bytes,
            capture_output=True,
            timeout=timeout_s,
            env=dict(_MINIMAL_WORKER_ENV),
            cwd=str(script.parent),
            shell=False,
            close_fds=True,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return _WorkerOutcome(status="BLOCKED", reason_code="WORKER_TIMEOUT")
    except OSError:
        return _WorkerOutcome(status="BLOCKED", reason_code="WORKER_EXEC_ERROR")
    return _parse_worker_stdout(role, proc)


def _build_result(
    *,
    status: str,
    reason_code: str,
    envelope_sha256: str | None = None,
    candidate_outcome: _WorkerOutcome = _SKIPPED_WORKER,
    reference_outcome: _WorkerOutcome = _SKIPPED_WORKER,
    row_count: int | None = None,
) -> dict[str, Any]:
    if status not in ("VERIFIED", "BLOCKED"):
        status = "BLOCKED"
        reason_code = "INTERNAL_ERROR"
    if status == "VERIFIED" and (
        candidate_outcome.status != "OK"
        or reference_outcome.status != "OK"
        or candidate_outcome.canonical_sha256 is None
        or candidate_outcome.canonical_sha256 != reference_outcome.canonical_sha256
        or row_count is None
        or row_count < 1
    ):
        status = "BLOCKED"
        reason_code = "INTERNAL_INCONSISTENCY"
        row_count = None
    body: dict[str, Any] = {
        "schema": RESULT_SCHEMA,
        "status": status,
        "synthetic": True,
        "effect_authorized": False,
        "operational": "BLOCKED",
        "reason_code": reason_code,
        "row_count": row_count if status == "VERIFIED" else None,
        "workers": {
            "candidate": {
                "status": candidate_outcome.status,
                "reason_code": candidate_outcome.reason_code,
            },
            "reference": {
                "status": reference_outcome.status,
                "reason_code": reference_outcome.reason_code,
            },
        },
        "digests": {
            "envelope_sha256": envelope_sha256,
            "candidate_source_sha256": candidate_outcome.source_sha256,
            "reference_source_sha256": reference_outcome.source_sha256,
            "candidate_canonical_sha256": candidate_outcome.canonical_sha256,
            "reference_canonical_sha256": reference_outcome.canonical_sha256,
        },
    }
    body["digests"]["result_sha256"] = _sha256_json(RESULT_SCHEMA, body)
    return body


def _validate_timeout(timeout_s: Any) -> float:
    if type(timeout_s) not in (int, float):
        raise _ValidationError("INVALID_TIMEOUT")
    val = float(timeout_s)
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TIMEOUT_SECONDS:
        raise _ValidationError("INVALID_TIMEOUT")
    return val


def _compare_envelope(envelope: Any, *, timeout_s: float) -> dict[str, Any]:
    if type(envelope) is not dict or frozenset(envelope.keys()) != _ENVELOPE_KEYS:
        return _build_result(status="BLOCKED", reason_code="INVALID_ENVELOPE")
    _validate_json_tree(envelope)
    cand_bytes = _canonical_json_bytes(envelope["candidate"])
    ref_bytes = _canonical_json_bytes(envelope["reference"])
    if len(cand_bytes) + len(ref_bytes) > MAX_STDIN_BYTES:
        return _build_result(status="BLOCKED", reason_code="INPUT_TOO_LARGE")
    envelope_sha256 = _sha256_json("smart_ads.h31.pair_envelope.v1", envelope)
    exe = _trusted_executable()
    script = _trusted_script_path()
    deadline = time.monotonic() + timeout_s

    def run(role, data):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return _WorkerOutcome(status="BLOCKED", reason_code="WORKER_TIMEOUT")
        result = _run_isolated_worker(role, data, exe=exe, script=script, timeout_s=remaining)
        if result.status == "OK":
            if time.monotonic() > deadline:
                return _WorkerOutcome(status="BLOCKED", reason_code="WORKER_TIMEOUT")
            expected = _sha256_json(f"smart_ads.h31.{role}_source.v1", envelope[role])
            if result.source_sha256 != expected:
                return _WorkerOutcome(status="BLOCKED", reason_code="WORKER_INCONSISTENT_OUTPUT")
        return result

    cand_out = run("candidate", cand_bytes)
    ref_out = run("reference", ref_bytes) if cand_out.status == "OK" else _SKIPPED_WORKER
    if cand_out.status != "OK" or ref_out.status != "OK":
        reason = cand_out.reason_code if cand_out.status != "OK" else ref_out.reason_code
        return _build_result(
            status="BLOCKED",
            reason_code=reason,
            envelope_sha256=envelope_sha256,
            candidate_outcome=cand_out,
            reference_outcome=ref_out,
        )
    if cand_out.metadata_sha256 != ref_out.metadata_sha256:
        reason = "METADATA_MISMATCH"
    elif (
        cand_out.row_count != ref_out.row_count
        or cand_out.row_keys_sha256 != ref_out.row_keys_sha256
    ):
        reason = "ROW_KEYS_MISMATCH"
    elif cand_out.metrics_sha256 != ref_out.metrics_sha256:
        reason = "METRICS_MISMATCH"
    elif cand_out.canonical_sha256 != ref_out.canonical_sha256:
        reason = "CANONICAL_MISMATCH"
    else:
        return _build_result(
            status="VERIFIED",
            reason_code="OK",
            envelope_sha256=envelope_sha256,
            candidate_outcome=cand_out,
            reference_outcome=ref_out,
            row_count=cand_out.row_count,
        )
    return _build_result(
        status="BLOCKED",
        reason_code=reason,
        envelope_sha256=envelope_sha256,
        candidate_outcome=cand_out,
        reference_outcome=ref_out,
    )


def _compare_raw_bytes(raw_bytes: bytes, *, timeout_s: float) -> dict[str, Any]:
    parsed = _loads_strict(raw_bytes, max_bytes=MAX_STDIN_BYTES)
    return _compare_envelope(parsed, timeout_s=timeout_s)


def compare(
    candidate: Any = _UNSET,
    reference: Any = _UNSET,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Compare candidate and reference synthetic payloads in isolated workers.

    Accepts compare(candidate, reference), compare(pair_dict_or_json), or
    compare() reading bounded JSON from non-TTY stdin. Always returns a
    fail-closed synthetic result with effect_authorized=False and
    operational="BLOCKED".
    """
    try:
        valid_timeout = _validate_timeout(timeout_s)
        if candidate is _UNSET and reference is _UNSET:
            isatty = getattr(sys.stdin, "isatty", None)
            if callable(isatty) and isatty():
                raise _ValidationError("MISSING_INPUT")
            raw = _read_bounded_stream(sys.stdin, MAX_STDIN_BYTES)
            return _compare_raw_bytes(raw, timeout_s=valid_timeout)
        if reference is _UNSET:
            if type(candidate) is bytes:
                return _compare_raw_bytes(candidate, timeout_s=valid_timeout)
            if type(candidate) is str:
                return _compare_raw_bytes(
                    candidate.encode("utf-8"), timeout_s=valid_timeout
                )
            return _compare_envelope(candidate, timeout_s=valid_timeout)
        if candidate is _UNSET:
            raise _ValidationError("INVALID_ENVELOPE")
        return _compare_envelope(
            {"candidate": candidate, "reference": reference},
            timeout_s=valid_timeout,
        )
    except _ValidationError as exc:
        return _build_result(status="BLOCKED", reason_code=exc.code)
    except Exception:
        return _build_result(status="BLOCKED", reason_code="INTERNAL_ERROR")


def _write_json_line(stream: Any, payload: dict[str, Any]) -> None:
    stream.write(_canonical_json_bytes(payload).decode("utf-8") + "\n")
    stream.flush()


def _run_worker_cli(
    role: str,
    *,
    stdin_stream: Any = None,
    stdout_stream: Any = None,
) -> int:
    out = stdout_stream if stdout_stream is not None else sys.stdout
    try:
        if role not in _ROLES:
            raise _ValidationError("INVALID_WORKER_ROLE")
        if not sys.flags.isolated:
            raise _ValidationError("WORKER_NOT_ISOLATED")
        raw = _read_bounded_stream(
            stdin_stream if stdin_stream is not None else sys.stdin,
            MAX_WORKER_INPUT_BYTES,
        )
        parsed = _loads_strict(raw, max_bytes=MAX_WORKER_INPUT_BYTES)
        result = (
            _normalize_candidate(parsed)
            if role == "candidate"
            else _normalize_reference(parsed)
        )
        _write_json_line(out, result)
        return 0
    except _ValidationError as exc:
        _write_json_line(out, {"ok": False, "role": role, "reason_code": exc.code})
        return 1
    except Exception:
        _write_json_line(
            out, {"ok": False, "role": role, "reason_code": "WORKER_INTERNAL_ERROR"}
        )
        return 1


def main(
    argv: list[str] | None = None,
    *,
    stdin_stream: Any = None,
    stdout_stream: Any = None,
) -> int:
    args = list(sys.argv[1:]) if argv is None else list(argv)
    if len(args) == 2 and args[0] == _WORKER_FLAG and args[1] in _ROLES:
        return _run_worker_cli(
            args[1], stdin_stream=stdin_stream, stdout_stream=stdout_stream
        )
    out = stdout_stream if stdout_stream is not None else sys.stdout
    if args:
        _write_json_line(out, _build_result(status="BLOCKED", reason_code="INVALID_CLI_ARGS"))
        return 1
    try:
        stream = stdin_stream if stdin_stream is not None else sys.stdin
        if getattr(stream, "isatty", lambda: False)():
            raise _ValidationError("MISSING_INPUT")
        raw = _read_bounded_stream(stream, MAX_STDIN_BYTES)
        result = _compare_raw_bytes(raw, timeout_s=DEFAULT_TIMEOUT_SECONDS)
    except _ValidationError as exc:
        result = _build_result(status="BLOCKED", reason_code=exc.code)
    except Exception:
        result = _build_result(status="BLOCKED", reason_code="INTERNAL_ERROR")
    _write_json_line(out, result)
    return 0 if result["status"] == "VERIFIED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
