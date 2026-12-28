"""Tests for isolated Smart Ads H3.1 synthetic pair rehearsal comparator."""

from __future__ import annotations

import io
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

import pytest

from tools.runtime_host import h31_pair
from tools.runtime_host.h31_pair import (
    CANDIDATE_SCHEMA,
    FIXED_CURRENCY,
    FIXED_GRANULARITY,
    FIXED_SYNTHETIC_ACCOUNT,
    FIXED_TIMEZONE,
    FIXED_VERSION,
    MAX_CLICKS,
    MAX_IMPRESSIONS,
    MAX_SPEND_MICROS,
    MAX_STDIN_BYTES,
    MAX_WORKER_OUTPUT_BYTES,
    REFERENCE_SCHEMA,
    compare,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")


def example() -> dict[str, Any]:
    """Independent valid synthetic candidate/reference pair for tests."""
    return {
        "candidate": {
            "schema": CANDIDATE_SCHEMA,
            "version": FIXED_VERSION,
            "account_id": FIXED_SYNTHETIC_ACCOUNT,
            "utc_day": "2026-01-15",
            "timezone": FIXED_TIMEZONE,
            "currency": FIXED_CURRENCY,
            "granularity": FIXED_GRANULARITY,
            "rows": [
                {
                    "row_key": "syn:camp_001:adset_001:ad_001",
                    "impressions": 1250,
                    "clicks": 47,
                    "spend_brl_micros": 12_345_678,
                },
                {
                    "row_key": "syn:camp_001:adset_002:ad_009",
                    "impressions": 0,
                    "clicks": 0,
                    "spend_brl_micros": 0,
                },
                {
                    "row_key": "syn:camp_002:adset_001:ad_003",
                    "impressions": 50_000,
                    "clicks": 1_200,
                    "spend_brl_micros": 250_000_000,
                },
            ],
        },
        "reference": {
            "schema": REFERENCE_SCHEMA,
            "contract_version": FIXED_VERSION,
            "synthetic_account": FIXED_SYNTHETIC_ACCOUNT,
            "report_utc_day": "2026-01-15",
            "report_timezone": FIXED_TIMEZONE,
            "currency_code": FIXED_CURRENCY,
            "report_granularity": FIXED_GRANULARITY,
            "records": [
                {
                    "key": "syn:camp_001:adset_001:ad_001",
                    "metrics": {
                        "impressions": 1250,
                        "clicks": 47,
                        "spend_brl": "12.345678",
                    },
                },
                {
                    "key": "syn:camp_001:adset_002:ad_009",
                    "metrics": {
                        "impressions": 0,
                        "clicks": 0,
                        "spend_brl": "0.00",
                    },
                },
                {
                    "key": "syn:camp_002:adset_001:ad_003",
                    "metrics": {
                        "impressions": 50_000,
                        "clicks": 1_200,
                        "spend_brl": "250",
                    },
                },
            ],
        },
    }


def _assert_safe_invariants(result: dict[str, Any]) -> None:
    assert result["synthetic"] is True
    assert result["effect_authorized"] is False
    assert result["operational"] == "BLOCKED"
    assert SHA256_RE.fullmatch(result["digests"]["result_sha256"])


def _run_cli(raw_input: bytes, *extra_args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-m", "tools.runtime_host.h31_pair", *extra_args],
        input=raw_input,
        cwd=str(REPO_ROOT),
        capture_output=True,
        timeout=15,
        check=False,
    )


def test_verified_api_cli_determinism_and_row_order_independence() -> None:
    pair = example()
    res_pair = compare(pair)
    res_two_args = compare(pair["candidate"], pair["reference"])
    proc = _run_cli(json.dumps(pair).encode("utf-8"))

    assert proc.returncode == 0
    assert proc.stderr == b""
    res_cli = json.loads(proc.stdout.decode("utf-8"))

    assert res_pair == res_two_args == res_cli
    _assert_safe_invariants(res_pair)
    assert res_pair["status"] == "VERIFIED"
    assert res_pair["reason_code"] == "OK"
    assert res_pair["row_count"] == 3
    digests = res_pair["digests"]
    for key in (
        "envelope_sha256",
        "candidate_source_sha256",
        "reference_source_sha256",
        "candidate_canonical_sha256",
        "reference_canonical_sha256",
        "result_sha256",
    ):
        assert SHA256_RE.fullmatch(digests[key])
    assert digests["candidate_canonical_sha256"] == digests["reference_canonical_sha256"]
    assert digests["candidate_source_sha256"] != digests["reference_source_sha256"]

    reordered = example()
    reordered["reference"]["records"].reverse()
    res_reordered = compare(reordered)
    _assert_safe_invariants(res_reordered)
    assert res_reordered["status"] == "VERIFIED"
    assert (
        res_reordered["digests"]["candidate_canonical_sha256"]
        == res_pair["digests"]["candidate_canonical_sha256"]
    )


def test_compare_zero_args_stdin_and_tty_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pair = example()
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(pair)))
    res_ok = compare()
    assert res_ok == compare(pair)

    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    res_empty = compare()
    _assert_safe_invariants(res_empty)
    assert res_empty["status"] == "BLOCKED"
    assert res_empty["reason_code"] == "EMPTY_INPUT"

    class _FakeTty:
        def isatty(self) -> bool:
            return True

        def read(self, _n: int = -1) -> str:
            raise AssertionError("must not read interactive tty")

    monkeypatch.setattr(sys, "stdin", _FakeTty())
    res_tty = compare()
    _assert_safe_invariants(res_tty)
    assert res_tty["status"] == "BLOCKED"
    assert res_tty["reason_code"] == "MISSING_INPUT"


def test_worker_isolation_minimal_env_and_split_payloads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SMART_ADS_FAKE_CREDENTIAL", "do-not-inherit-secret")
    monkeypatch.setenv("PYTHONPATH", "/tmp/untrusted_dir")
    recorded: list[tuple[list[str], dict[str, Any]]] = []
    real_run = subprocess.run

    def _spy_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        recorded.append((list(cmd), dict(kwargs)))
        return real_run(cmd, **kwargs)

    monkeypatch.setattr(h31_pair.subprocess, "run", _spy_run)
    result = compare(example())
    assert result["status"] == "VERIFIED"
    assert len(recorded) == 2

    expected_exe = str(Path(sys.executable).resolve(strict=True))
    expected_script = str(Path(h31_pair.__file__).resolve(strict=True))
    roles_seen: dict[str, bytes] = {}
    for cmd, kwargs in recorded:
        assert cmd[:4] == [expected_exe, "-I", expected_script, "--h31-worker"]
        assert kwargs["shell"] is False
        assert kwargs["close_fds"] is True
        assert kwargs["env"] == {"TZ": "UTC", "LC_ALL": "C", "LANG": "C"}
        assert "SMART_ADS_FAKE_CREDENTIAL" not in kwargs["env"]
        assert "PYTHONPATH" not in kwargs["env"]
        roles_seen[cmd[4]] = kwargs["input"]

    assert set(roles_seen) == {"candidate", "reference"}
    assert b'"spend_brl_micros":' in roles_seen["candidate"]
    assert b'"spend_brl":' not in roles_seen["candidate"]
    assert b'"records":' not in roles_seen["candidate"]
    assert b'"spend_brl":' in roles_seen["reference"]
    assert b'"spend_brl_micros":' not in roles_seen["reference"]
    assert b'"rows":' not in roles_seen["reference"]


def test_worker_rejects_non_isolated_execution() -> None:
    script = str(Path(h31_pair.__file__).resolve(strict=True))
    proc = subprocess.run(
        [sys.executable, script, "--h31-worker", "candidate"],
        input=json.dumps(example()["candidate"]).encode("utf-8"),
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 1
    out = json.loads(proc.stdout.decode("utf-8"))
    assert out == {"ok": False, "role": "candidate", "reason_code": "WORKER_NOT_ISOLATED"}


def test_rejects_duplicate_json_keys_and_floats() -> None:
    pair = example()
    compact = json.dumps(pair, separators=(",", ":"))
    dup_nested = compact.replace(
        '"impressions":1250', '"impressions":1250,"impressions":1250', 1
    )
    res_dup = compare(dup_nested)
    _assert_safe_invariants(res_dup)
    assert res_dup["status"] == "BLOCKED"
    assert res_dup["reason_code"] == "DUPLICATE_JSON_KEY"

    dup_top = '{"candidate":{},"candidate":{},"reference":{}}'
    res_dup_top = compare(dup_top)
    _assert_safe_invariants(res_dup_top)
    assert res_dup_top["status"] == "BLOCKED"
    assert res_dup_top["reason_code"] == "DUPLICATE_JSON_KEY"

    float_json = compact.replace('"impressions":1250', '"impressions":1250.0', 1)
    res_float_json = compare(float_json)
    _assert_safe_invariants(res_float_json)
    assert res_float_json["status"] == "BLOCKED"
    assert res_float_json["reason_code"] == "FLOAT_NOT_ALLOWED"

    nan_json = compact.replace('"impressions":1250', '"impressions":NaN', 1)
    res_nan = compare(nan_json)
    _assert_safe_invariants(res_nan)
    assert res_nan["status"] == "BLOCKED"
    assert res_nan["reason_code"] == "NON_FINITE_NUMBER_NOT_ALLOWED"

    py_float_pair = example()
    py_float_pair["candidate"]["rows"][0]["impressions"] = 1250.0
    res_py_float = compare(py_float_pair)
    _assert_safe_invariants(res_py_float)
    assert res_py_float["status"] == "BLOCKED"
    assert res_py_float["reason_code"] == "FLOAT_NOT_ALLOWED"


def test_rejects_bools_extra_keys_and_invalid_timeout() -> None:
    for field in ("impressions", "clicks", "spend_brl_micros"):
        bad = example()
        bad["candidate"]["rows"][0][field] = True
        res = compare(bad)
        _assert_safe_invariants(res)
        assert res["status"] == "BLOCKED"
        assert res["reason_code"] == "INVALID_INTEGER"

    bad_ref_bool = example()
    bad_ref_bool["reference"]["records"][0]["metrics"]["spend_brl"] = False
    res_ref_bool = compare(bad_ref_bool)
    _assert_safe_invariants(res_ref_bool)
    assert res_ref_bool["status"] == "BLOCKED"
    assert res_ref_bool["reason_code"] == "INVALID_DECIMAL_STRING"

    extra_env = example()
    extra_env["extra"] = 1
    assert compare(extra_env)["status"] == "BLOCKED"

    extra_cand = example()
    extra_cand["candidate"]["extra"] = "x"
    assert compare(extra_cand)["reason_code"] == "INVALID_CANDIDATE_KEYS"

    extra_row = example()
    extra_row["candidate"]["rows"][0]["extra"] = 1
    assert compare(extra_row)["reason_code"] == "INVALID_ROW_KEYS"

    extra_metrics = example()
    extra_metrics["reference"]["records"][0]["metrics"]["extra"] = 1
    assert compare(extra_metrics)["reason_code"] == "INVALID_METRICS_KEYS"

    swapped = example()
    res_swapped = compare(swapped["reference"], swapped["candidate"])
    _assert_safe_invariants(res_swapped)
    assert res_swapped["status"] == "BLOCKED"

    for bad_timeout in (True, 0, -1.0, float("nan"), 120.0):
        res_t = compare(example(), timeout_s=bad_timeout)  # type: ignore[arg-type]
        _assert_safe_invariants(res_t)
        assert res_t["status"] == "BLOCKED"
        assert res_t["reason_code"] == "INVALID_TIMEOUT"


@pytest.mark.parametrize(
    "bad_decimal",
    [
        "12.3456789",
        "-0.01",
        "-0",
        "+1.00",
        "1e2",
        "01.00",
        " 1.00",
        "1.00 ",
        "12.",
        ".50",
        "NaN",
        "",
        123,
    ],
)
def test_rejects_invalid_reference_decimal_strings(bad_decimal: Any) -> None:
    pair = example()
    pair["reference"]["records"][0]["metrics"]["spend_brl"] = bad_decimal
    res = compare(pair)
    _assert_safe_invariants(res)
    assert res["status"] == "BLOCKED"
    assert res["reason_code"] == "INVALID_DECIMAL_STRING"


def test_rejects_duplicates_empty_bounds_and_mismatches() -> None:
    dup_row = example()
    dup_row["candidate"]["rows"].append(dict(dup_row["candidate"]["rows"][0]))
    assert compare(dup_row)["reason_code"] == "DUPLICATE_ROW_KEY"

    empty_rows = example()
    empty_rows["candidate"]["rows"] = []
    assert compare(empty_rows)["reason_code"] == "EMPTY_OR_INVALID_ROWS"

    missing_row = example()
    missing_row["reference"]["records"].pop()
    assert compare(missing_row)["reason_code"] == "ROW_KEYS_MISMATCH"

    spend_mismatch = example()
    spend_mismatch["reference"]["records"][0]["metrics"]["spend_brl"] = "12.345679"
    assert compare(spend_mismatch)["reason_code"] == "METRICS_MISMATCH"

    day_mismatch = example()
    day_mismatch["reference"]["report_utc_day"] = "2026-01-16"
    assert compare(day_mismatch)["reason_code"] == "METADATA_MISMATCH"

    bad_day = example()
    bad_day["candidate"]["utc_day"] = "2026-02-30"
    assert compare(bad_day)["reason_code"] == "INVALID_UTC_DAY"

    bad_account = example()
    bad_account["candidate"]["account_id"] = "act_real_12345"
    assert compare(bad_account)["reason_code"] == "INVALID_ACCOUNT"

    neg_clicks = example()
    neg_clicks["candidate"]["rows"][0]["clicks"] = -1
    assert compare(neg_clicks)["reason_code"] == "CLICKS_OUT_OF_RANGE"

    over_imp = example()
    over_imp["candidate"]["rows"][0]["impressions"] = MAX_IMPRESSIONS + 1
    assert compare(over_imp)["reason_code"] == "IMPRESSIONS_OUT_OF_RANGE"

    over_clicks = example()
    over_clicks["reference"]["records"][0]["metrics"]["clicks"] = MAX_CLICKS + 1
    assert compare(over_clicks)["reason_code"] == "CLICKS_OUT_OF_RANGE"

    over_spend = example()
    over_spend["candidate"]["rows"][0]["spend_brl_micros"] = MAX_SPEND_MICROS + 1
    assert compare(over_spend)["reason_code"] == "SPEND_OUT_OF_RANGE"


def test_rejects_worker_timeout_partial_and_inconsistent_outputs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = []

    def _raise_timeout(*_args: Any, **_kwargs: Any) -> Any:
        calls.append(1)
        raise subprocess.TimeoutExpired(cmd=["python"], timeout=0.01)

    monkeypatch.setattr(h31_pair.subprocess, "run", _raise_timeout)
    res_timeout = compare(example(), timeout_s=0.05)
    assert len(calls) == 1 and res_timeout["workers"]["reference"]["status"] == "SKIPPED"
    _assert_safe_invariants(res_timeout)
    assert res_timeout["status"] == "BLOCKED"
    assert res_timeout["reason_code"] == "WORKER_TIMEOUT"

    cases = [
        (0, b'{"ok":tru', "WORKER_PARTIAL_OUTPUT"),
        (0, b"", "WORKER_PARTIAL_OUTPUT"),
        (0, b"x" * (MAX_WORKER_OUTPUT_BYTES + 1), "WORKER_OUTPUT_TOO_LARGE"),
        (
            0,
            b'{"ok":false,"role":"candidate","reason_code":"INVALID_JSON"}',
            "WORKER_INCONSISTENT_OUTPUT",
        ),
        (
            1,
            b'{"ok":false,"role":"reference","reason_code":"INVALID_JSON"}',
            "WORKER_INCONSISTENT_OUTPUT",
        ),
        (
            1,
            b'{"ok":false,"role":"candidate","reason_code":"SECRET_TRACEBACK_LEAK"}',
            "WORKER_INVALID_OUTPUT",
        ),
    ]
    for rc, stdout_bytes, expected_reason in cases:
        def _fake_run(
            cmd: list[str],
            *_args: Any,
            _rc: int = rc,
            _out: bytes = stdout_bytes,
            **_kwargs: Any,
        ) -> subprocess.CompletedProcess[bytes]:
            if cmd[-1] == "candidate":
                return subprocess.CompletedProcess(cmd, _rc, _out, b"SECRET_STDERR")
            return subprocess.CompletedProcess(
                cmd,
                1,
                b'{"ok":false,"role":"reference","reason_code":"INVALID_JSON"}',
                b"",
            )

        monkeypatch.setattr(h31_pair.subprocess, "run", _fake_run)
        res = compare(example())
        _assert_safe_invariants(res)
        assert res["status"] == "BLOCKED"
        assert res["reason_code"] == res["workers"]["candidate"]["reason_code"] == expected_reason
        serialized = json.dumps(res)
        assert "SECRET_TRACEBACK_LEAK" not in serialized
        assert "SECRET_STDERR" not in serialized


def test_cli_bounds_and_zero_raw_payload_leakage() -> None:
    sentinel = "SENSITIVE_SENTINEL_PAYLOAD_999"
    bad = example()
    bad["candidate"]["account_id"] = sentinel
    res = compare(bad)
    _assert_safe_invariants(res)
    assert res["status"] == "BLOCKED"
    assert sentinel not in json.dumps(res)

    proc_bad = _run_cli(f'{{"broken":"{sentinel}"'.encode("utf-8"))
    assert proc_bad.returncode == 1
    assert proc_bad.stderr == b""
    assert sentinel not in proc_bad.stdout.decode("utf-8")
    out_bad = json.loads(proc_bad.stdout.decode("utf-8"))
    _assert_safe_invariants(out_bad)
    assert out_bad["reason_code"] == "INVALID_JSON"

    proc_big = _run_cli(b" " * (MAX_STDIN_BYTES + 1))
    assert proc_big.returncode == 1
    assert json.loads(proc_big.stdout.decode("utf-8"))["reason_code"] == "INPUT_TOO_LARGE"

    proc_utf8 = _run_cli(b"\xff\xfe")
    assert proc_utf8.returncode == 1
    assert json.loads(proc_utf8.stdout.decode("utf-8"))["reason_code"] == "INVALID_UTF8"

    proc_args = _run_cli(b"{}", "--unexpected")
    assert proc_args.returncode == 1
    assert json.loads(proc_args.stdout.decode("utf-8"))["reason_code"] == "INVALID_CLI_ARGS"


@pytest.mark.parametrize("role", ["candidate", "reference"])
def test_rejects_substituted_source(monkeypatch, role):
    run = subprocess.run

    def substitute(cmd, **kwargs):
        proc = run(cmd, **kwargs)
        if cmd[-1] == role:
            data = json.loads(proc.stdout)
            data["source_sha256"] = "f" * 64
            proc.stdout = json.dumps(data).encode()
        return proc

    monkeypatch.setattr(h31_pair.subprocess, "run", substitute)
    result = compare(example())
    assert result["status"] == "BLOCKED"
    assert result["reason_code"] == "WORKER_INCONSISTENT_OUTPUT"


def test_cli_tty_returns_without_reading():
    import io
    from types import SimpleNamespace
    output = io.StringIO()
    assert h31_pair.main(argv=[], stdin_stream=SimpleNamespace(isatty=lambda: True), stdout_stream=output) == 1
    assert json.loads(output.getvalue())["reason_code"] == "MISSING_INPUT"
