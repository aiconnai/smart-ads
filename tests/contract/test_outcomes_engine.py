"""Offline Outcomes regression suite. Only the public API consumes these bytes."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

import pytest

from tools.outcomes import evaluate_outcomes


DOCS = Path(__file__).parents[2] / "docs/outcomes"
PILOT = (DOCS / "piloto.json").read_bytes()
NEXT = (DOCS / "revisao-externa.json").read_bytes()


def evaluate(*inputs):
    return evaluate_outcomes([x if isinstance(x, bytes) else json.dumps(x).encode() for x in inputs],
                             scope="finance")


def test_pilot():
    report = evaluate(PILOT, PILOT)
    assert report == evaluate(PILOT)
    assert report["receipt"]["sha256"] == sha256(PILOT).hexdigest()
    assert report["receipt"]["status"] == "restricted"
    assert report["receipt"]["coverage"] == {"total": 3, "d30": 3, "d180": 3}
    assert report["totals"]["acquisition"] == "18500.00"
    a, b, c = report["rows"]
    assert [x["cpl"] for x in (a, b, c)] == ["50.00", "100.00", "75.00"]
    assert [x["cost_per_milestone"] for x in (a, b, c)] == ["1250.00", "625.00", "875.00"]
    assert a["rank"] == {"d30": 2, "primary": 2, "split": 2, "without_largest": 1}
    assert b["rank"]["d30"] == 1 and b["rank"]["without_largest"] == 2
    assert c["rank"] == {}
    assert b["sign_change"] and c["sign_change"]
    assert report["review_required"]
    totals = report["totals"]
    assert totals["primary"]["balance"] == totals["split"]["balance"] == "16500.00"
    assert totals["primary"]["margin_pct"] == "34.38"
    assert totals["without_largest"]["balance"] == "-8500.00"
    assert totals["without_largest"]["margin_pct"] == "-65.38"


@pytest.mark.parametrize("scope", ["marketing", "unknown", None])
def test_suppression_cannot_be_used_to_detect_failure_or_coverage(scope):
    assert evaluate_outcomes([b"{"], scope=scope) == evaluate_outcomes([PILOT]) == {"status": "suppressed"}


@pytest.mark.parametrize("raw", [
    PILOT.replace(b"120,", b"120.0,"), PILOT.replace(b"120,", b"12e1,"),
    PILOT.replace(b"120,", b"true,"), PILOT.replace(b"120,", b"9007199254740992,"),
    PILOT.replace(b'"source":', b'"source": "synthetic", "source":'),
    PILOT.replace(b"synthetic", b"declared"), PILOT.replace(b"2025-07-30", b"2025-02-29"),
    PILOT.replace(b"2025-07-30", b"20250730"), PILOT.replace(b"2025-07-30", b"2025-07-29"),
    PILOT.replace(b"2025-01", b"0000-01"), PILOT.replace(b"ACCT01", b"ACCT01\\n"),
    b'{"secret": "never print this"}', b"\xff", b"null",
])
def test_rejection_is_redacted_and_never_contests_a_good_revision(raw):
    assert evaluate(raw) == {"disposition": "rejected", "rejected": [sha256(raw).hexdigest()]}
    result = evaluate(raw, NEXT, PILOT)
    assert result["disposition"] == "selected" and result["receipt"]["revision"] == 2
    assert result["rejected"] == evaluate(raw)["rejected"]


def test_diagnostic_for_competing_series_and_regressing_cutoff():
    last = dict(json.loads(NEXT), revision=3)
    competing = dict(last, batch="OTHER")
    assert evaluate(competing, PILOT)["disposition"] == "concurrent"
    assert evaluate(dict(last, tenant="OTHER"), PILOT)["disposition"] == "mixed_scope"
    variant = NEXT + b"\n"
    conflict = evaluate(PILOT, NEXT, variant, last)
    assert conflict == evaluate(variant, last, NEXT, PILOT)
    assert conflict["history_through"] == 1 and len(conflict["contested"]) == 3
    assert "receipt" not in conflict
    first = dict(json.loads(PILOT), cutoff="2025-12-01")
    assert evaluate(first, NEXT)["disposition"] == "conflict"


def test_external_cash_preserves_receipts_but_halts_financial_ranking():
    external = evaluate(NEXT)
    assert external == evaluate(NEXT, NEXT)
    assert external["receipt"] == evaluate(NEXT, PILOT, NEXT)["receipt"]
    assert external["receipt"]["ranking_suspended"]
    assert external["receipt"]["reason"] == ["excluded_cash"]
    assert external["totals"] == evaluate(PILOT)["totals"]
    assert external["rows"][1]["rank"] == {"d30": 1}


@pytest.mark.parametrize(("cutoff", "status", "ready"), [
    ("2025-03-01", "wait30", False), ("2025-03-02", "missing30", False),
    ("2025-03-02", "wait180", True), ("2025-07-29", "wait180", True),
    ("2025-07-30", "missing180", True),
])
def test_coverage_precedes_d30_and_d180(cutoff, status, ready):
    data = dict(json.loads(PILOT), cutoff=cutoff, bridge=None, cash_control=None, stress_status="pending")
    for row in data["rows"]:
        row["d180"] = None
        if not ready:
            row["d30"] = None
    snapshot = evaluate(data)
    assert snapshot["receipt"]["status"] == status
    assert snapshot["receipt"]["missing_rows"] == [0, 1, 2]
    assert snapshot["totals"]["media"] == "15000.00"
    assert ("cpl" in snapshot["rows"][0]) == ready
    assert "primary" not in snapshot["totals"] and "bridge" not in snapshot


def test_later_revision_does_not_inherit_financial_data():
    data = dict(json.loads(NEXT), stress_status="pending", bridge=None)
    for row in data["rows"]:
        row["d180"].update(split=None, without_largest=None)
    pending = evaluate(PILOT, data)
    assert pending["receipt"]["status"] == "missing180"
    assert pending["diagnostics"] == ["bridge"]
    assert "primary" not in pending["rows"][0]
    data["rows"][0]["d180"]["split"] = data["rows"][0]["d180"]["primary"]
    assert evaluate(data)["disposition"] == "rejected"


@pytest.mark.parametrize("case", ["control", "outgoing", "outside", "partial", "allocation", "stress", "no_positive"])
def test_bad_financials_leave_only_d30(case):
    data = json.loads(PILOT)
    first, b, c = (r["d180"] for r in data["rows"])
    if case == "control":
        data["cash_control"]["received"] += 1
    elif case == "outgoing":
        data["bridge"].update(outgoing_deals=1, cross_scope_deals=1)
    elif case == "outside":
        data["bridge"]["outside_received"] = 1
    elif case == "partial":
        first["split"] = None
    elif case == "allocation":
        b["split"], c["split"] = c["primary"], b["primary"]
    elif case == "stress":
        first["without_largest"]["received"] -= 1
    else:
        data["stress_status"] = "no_positive"
    snapshot = evaluate(data)
    assert snapshot["receipt"]["status"] == "divergent180"
    assert snapshot["diagnostics"] and snapshot["receipt"]["unknown_cash"] is None
    assert snapshot["rows"][0]["cpl"] == "50.00"
    assert "primary" not in snapshot["rows"][0] and "bridge" not in snapshot


@pytest.mark.parametrize("case", ["duplicate", "no_account", "unknown", "media", "funnel", "extra", "no_leads"])
def test_input_integrity(case):
    data = json.loads(PILOT)
    row = data["rows"][0]
    if case == "duplicate":
        data["rows"].append(deepcopy(row))
    elif case == "no_account":
        data["campaign_controls"].append(dict(data["campaign_controls"][0], account="GHOST", media=0, other=0))
    elif case == "unknown":
        data["media_controls"].append(dict(channel="UNKNOWN", account="X", total=0))
    elif case == "media":
        data["media_controls"][0]["total"] -= 1
    elif case == "funnel":
        row["d30"]["qualified"] = 0
    elif case == "extra":
        row["address"] = "forbidden"
    else:
        row.update(leads=0, d30=dict(qualified=0, milestones=0))
    assert evaluate(data)["disposition"] == "rejected"


def test_unknown_cash_is_separate_and_never_ranked():
    data = json.loads(PILOT)
    identity = dict(channel="UNKNOWN", account="UNKNOWN", campaign="UNKNOWN")
    data["rows"][0].update(identity, media=0, other=0)
    data["campaign_controls"][0].update(identity, media=0, other=0)
    data["media_controls"][0]["total"] -= 600000
    data["media_controls"].append(dict(channel="UNKNOWN", account="UNKNOWN", total=0))
    snapshot = evaluate(data)
    assert snapshot["rows"][0]["rank"] == {}
    assert snapshot["receipt"]["unknown_cash"] == {"received": 1300000, "deductions": 300000}
    assert snapshot["media_attributed"]["primary"]["received"] == "35000.00"


def test_ties_zero_denominators_and_unavailable_sensitivity():
    data = json.loads(PILOT)
    a, b, c = data["rows"]
    a["d30"]["milestones"] = b["d30"]["milestones"]
    c.update(leads=0, d30=dict(qualified=0, milestones=0))
    data["stress_status"] = "unavailable"
    for row in data["rows"]:
        row["d180"].update(split=None, without_largest=None)
    snapshot = evaluate(data)
    a, b, c = snapshot["rows"]
    assert a["rank"]["d30"] == b["rank"]["d30"] == 1
    assert "split" not in a and a["concentration"] == "inconclusive"
    assert c["cpl"] == c["primary"]["margin_pct"] == "undefined"
    assert c["primary"]["balance"] == "-3500.00"
    assert snapshot["review_required"]


def test_cli_optimized_python_fails_closed():
    def invoke(*args):
        return subprocess.run([sys.executable, "-B", "-O", "-m", "tools.outcomes", *args],
                              capture_output=True, cwd=DOCS.parents[1])
    assert json.loads(invoke(DOCS / "piloto.json").stdout) == {"status": "suppressed"}
    assert json.loads(invoke("--finance", DOCS / "piloto.json").stdout) == evaluate(PILOT)
    abbreviated = invoke("--f", DOCS / "piloto.json")
    assert abbreviated.returncode == 2 and not abbreviated.stdout
    rejected = invoke("--finance", DOCS / "outcomes.schema.json")
    assert rejected.returncode == 1 and json.loads(rejected.stdout)["disposition"] == "rejected"
    hidden = invoke(DOCS / "missing.json")
    assert hidden.returncode == 0 and json.loads(hidden.stdout) == {"status": "suppressed"}
    missing = invoke("--finance", DOCS / "missing.json")
    assert missing.returncode == 2 and not missing.stdout and b"missing.json" not in missing.stderr


def test_previous_d30_compares_same_campaign_even_after_reordering():
    first = json.loads(PILOT)
    first["rows"][1]["d30"]["milestones"] = 1
    latest = dict(json.loads(PILOT), revision=2)
    latest["rows"].reverse()
    alone = evaluate(latest)
    assert alone["previous_d30"] is None and alone["media_status"] == "declared"
    together = evaluate(latest, first)
    assert together["previous_d30"]["revision"] == 1
    assert together["previous_d30_order_change"] is True
    assert together["receipt"] == alone["receipt"]
    first["rows"][1]["d30"] = None
    assert evaluate(first, latest)["previous_d30"] is None


def test_empty_history_is_distinct_from_invalid_upload():
    assert evaluate() == {"disposition": "empty", "rejected": []}
    assert evaluate(b"")["disposition"] == "rejected"


@pytest.mark.parametrize("item", [bytearray(PILOT), PILOT.decode()])
def test_api_expects_original_bytes(item):
    with pytest.raises(TypeError, match="original bytes"):
        evaluate_outcomes([item], scope="finance")


def test_regressing_cutoff_preserves_only_older_history():
    second = dict(json.loads(NEXT), cutoff="2025-12-01")
    third = dict(json.loads(NEXT), revision=3, cutoff="2025-11-30")
    report = evaluate(third, PILOT, second)
    assert report["disposition"] == "conflict" and report["history_through"] == 2
    assert report["contested"] == [sha256(json.dumps(third).encode()).hexdigest()]
    mixed = evaluate(PILOT, dict(third, tenant="OTHER"))
    assert mixed == {"disposition": "mixed_scope", "rejected": []}


def test_excluded_cash_suspends_historical_financial_comparison():
    report = evaluate(PILOT, NEXT)
    assert report["previous_d30"]["revision"] == 1
    assert report["previous_d30_order_change"] is None
    assert report["order_change"] is None


def test_unattributed_cash_cannot_hide_media_portfolio_sign_change():
    data = json.loads(PILOT)
    data["media_controls"] = [dict(channel="META", account="ACCT01", total=600),
                              dict(channel="UNKNOWN", account="UNKNOWN", total=0)]
    data["cash_control"] = dict(received=3100, deductions=0)
    data["campaign_controls"] = []
    for row, cost, received, reduced in zip(data["rows"], (100, 0, 500), (1100, 2000, 0), (200, 2000, 0)):
        if not cost:
            row.update(channel="UNKNOWN", account="UNKNOWN", campaign="UNKNOWN")
        row.update(media=cost, other=0)
        data["campaign_controls"].append({k: row[k] for k in ("channel", "account", "campaign", "media", "other")})
        for name, cash in row["d180"].items():
            cash.update(received=reduced if name == "without_largest" else received, deductions=0)
    result = evaluate(data)
    assert not result["totals"]["sign_change"] and not any(r["sign_change"] for r in result["rows"])
    assert result["media_attributed"]["sign_change"] and result["review_required"]


def test_incomplete_d30_reports_unknown_order_changes():
    later = json.loads(NEXT)
    later["rows"][0]["d30"] = None
    result = evaluate(PILOT, later)
    assert result["previous_d30"]["revision"] == 1
    assert result["previous_d30_order_change"] is result["order_change"] is None
