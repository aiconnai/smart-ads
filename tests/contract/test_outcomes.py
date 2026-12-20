"""Executable examples of the proposed offline agreement, not a production importer."""
import json
from copy import deepcopy
from fractions import Fraction
from hashlib import sha256
from itertools import permutations
from pathlib import Path
from xml.etree import ElementTree

import pytest

DOCS = Path(__file__).resolve().parents[2] / "docs"
DATA = DOCS / "outcomes"
PILOT = (DATA / "piloto.json").read_bytes()
SCHEMA = json.loads((DATA / "outcomes.schema.json").read_bytes())


def test_closed_financial_contract():
    required = set(SCHEMA["required"])
    assert {"policy", "basis", "campaign_controls", "bridge", "stress_status"} <= required
    assert SCHEMA["properties"]["revision"]["maximum"] == 2**53 - 1
    assert "other" in SCHEMA["properties"]["campaign_controls"]["items"]["required"]


def test_process_records_partial_outcomes_and_replay():
    root = ElementTree.parse(DOCS / "bpmn/outcomes.bpmn")
    process = root.find("{*}process")
    edges = {(f.get("sourceRef"), f.get("targetRef")) for f in process.findall("{*}sequenceFlow")}
    assert {("Fresh", "Replay"), ("Milestones", "Provisional"), ("Provisional", "Mature"),
            ("Mature", "MatureStop"), ("Balanced", "BalancedStop"), ("Stress", "Release"), ("Release", "Report"),
            ("Report", "Decision")} <= edges
    for name in ("ReadyStop", "MatureStop", "BalancedStop"):
        assert "Registrar" in process.find(f"{{*}}task[@id='{name}']").get("name")
    assert {x.get("id") for x in process if x.get("id")} == {
        x.get("bpmnElement") for x in root.find(".//{*}BPMNPlane")
    }


# Test-only oracle. Implement just the closed subset used by this schema so CI
# needs no extra packages. Unsupported keywords must not silently disappear.
def _shape(value, schema):
    import re
    from datetime import date

    assert set(schema) <= {"$schema", "title", "type", "properties", "additionalProperties", "required",
                           "minimum", "maximum", "items", "minItems", "pattern", "const", "enum", "oneOf", "format"}
    if "oneOf" in schema:
        body, null = schema["oneOf"]
        assert null == {"type": "null"}
        if value is not None:
            _shape(value, body)
    elif "const" in schema:
        assert value == schema["const"]
    elif "enum" in schema:
        assert value in schema["enum"]
    elif schema["type"] == "object":
        assert type(value) is dict and schema["additionalProperties"] is False
        assert set(value) == set(schema["required"]) == set(schema["properties"])
        for key, item in value.items():
            _shape(item, schema["properties"][key])
    elif schema["type"] == "array":
        assert type(value) is list and len(value) >= schema["minItems"]
        for item in value:
            _shape(item, schema["items"])
    elif schema["type"] == "integer":
        assert type(value) is int and schema["minimum"] <= value <= schema["maximum"]
    else:
        assert schema["type"] == "string" and type(value) is str
        if schema.get("format") == "date":
            assert date.fromisoformat(value).isoformat() == value
        else:
            assert re.fullmatch(schema["pattern"], value)


def _unique(items):
    assert len(dict(items)) == len(items)
    return dict(items)


def _admit(raw):
    def reject_float(token):
        raise ValueError(token)

    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                      parse_float=reject_float, parse_constant=reject_float)
    _status(data)
    return data


def _select(*files):
    """Return disposition, usable revision, contested revisions and rejected hashes."""
    series, versions, rejected = set(), {}, set()
    for raw in set(files):
        digest = sha256(raw).hexdigest()
        try:
            x = _admit(raw)
        except (AssertionError, ValueError):
            rejected.add(digest)
            continue
        series.add(tuple(x[k] for k in ("tenant", "source", "cohort", "version", "policy", "basis", "batch")))
        versions.setdefault(x["revision"], set()).add((x["cutoff"], digest))
    if not versions:
        return "rejected", None, set(), rejected
    if len(series) > 1:
        return "concurrent", None, set(versions), rejected
    previous, last = "", None
    for revision, variants in sorted(versions.items()):
        if len(variants) != 1 or min(variants)[0] < previous:
            return "conflict", last, {n for n in versions if n >= revision}, rejected
        previous, _ = min(variants)
        last = revision
    return "selected", last, set(), rejected


def _costs(data):
    rows = data["rows"]
    key = ("channel", "account", "campaign", "front", "segment")

    def group(x, size):
        return tuple(x[k] for k in key[:size])

    assert len({group(x, 5) for x in rows}) == len(rows)
    for x in rows:
        if not x["leads"] and x["d180"] is not None:
            assert all(not any(v.values()) for v in x["d180"].values() if v is not None)
        if "UNKNOWN" in group(x, 3):
            assert group(x, 3) == ("UNKNOWN",) * 3 and x["media"] == x["other"] == 0
        if x["d30"] is not None:
            assert x["d30"]["milestones"] <= x["d30"]["qualified"] <= x["leads"]
    for controls, size, fields in [
        (data["media_controls"], 2, {"total": "media"}),
        (data["campaign_controls"], 3, {"media": "media", "other": "other"}),
    ]:
        index = _unique([(group(c, size), c) for c in controls])
        assert all(group(x, size) in index for x in rows + data["campaign_controls"])
        for identity, control in index.items():
            if "UNKNOWN" in identity:
                assert identity == ("UNKNOWN",) * size
                assert all(control[field] == 0 for field in fields)
            for field, metric in fields.items():
                assert control[field] == sum(x[metric] for x in rows if group(x, size) == identity)


def _finance(data):
    rows = data["rows"]
    bridge = data["bridge"]
    fields = ("received", "deductions")
    for mode in ("primary", "split"):
        values = [x["d180"][mode] for x in rows]
        if mode == "split" and all(v is None for v in values):
            continue
        assert all(v is not None for v in values)
        assert mode == "primary" or bridge["outgoing_deals"] == 0
        for field in fields:
            assert sum(v[field] for v in values) == data["cash_control"][field]
    assert bridge["cross_scope_deals"] >= bridge["outgoing_deals"]
    assert bridge["cross_scope_deals"] > bridge["outgoing_deals"] or not (bridge["outside_received"] or bridge["outside_deductions"])
    fronts = {r["front"] for r in rows if r["leads"]}
    for row in rows:
        primary, split = row["d180"]["primary"], row["d180"]["split"]
        if split is not None:
            for field in fields:
                assert split[field] >= (primary[field] + 1) // 2
                if len(fronts) <= 1:
                    assert split[field] == primary[field]
    changed = 0
    for x in rows:
        p, w = x["d180"]["primary"], x["d180"]["without_largest"]
        if data["stress_status"] == "unavailable":
            assert w is None
            continue
        assert w is not None
        if data["stress_status"] == "no_positive":
            assert p == w and p["received"] <= p["deductions"]
        if p != w:
            changed += 1
            assert p["received"] - w["received"] > p["deductions"] - w["deductions"] >= 0
    assert changed == int(data["stress_status"] == "removed")


def _status(data):
    from calendar import monthrange
    from datetime import date

    _shape(data, SCHEMA)
    _costs(data)
    year, month = map(int, data["cohort"].split("-"))
    age = (date.fromisoformat(data["cutoff"]) - date(year, month, monthrange(year, month)[1])).days
    assert age >= 0
    rows = data["rows"]
    if age < 30:
        assert all(x["d30"] is None for x in rows)
    if age < 180:
        assert data["bridge"] is data["cash_control"] is None
        assert all(x["d180"] is None for x in rows)
    if data["bridge"] and not any(x["leads"] for x in rows):
        assert not any(data["bridge"].values())
    partial = data["bridge"] is None or data["cash_control"] is None or any(x["d180"] is None for x in rows)
    assert partial == (data["stress_status"] == "pending")
    if partial:
        assert all(x["d180"] is None or x["d180"]["split"] is x["d180"]["without_largest"] is None
                   for x in rows)
    if any(x["d30"] is None for x in rows):
        return "wait30" if age < 30 else "missing30"
    if partial:
        return "wait180" if age < 180 else "missing180"
    try:
        _finance(data)
    except AssertionError:
        return "divergent180"
    return "restricted"


def _early(cutoff):
    x = json.loads(PILOT)
    x.update(cutoff=cutoff, bridge=None, cash_control=None, stress_status="pending")
    for r in x["rows"]:
        r["d180"] = None
        if cutoff < "2025-03-02":
            r["d30"] = None
    return x


@pytest.mark.parametrize("cutoff,status", [
    ("2025-03-01", "wait30"), ("2025-03-02", "wait180"),
    ("2025-07-29", "wait180"), ("2025-07-30", "missing180"),
])
def test_windows(cutoff, status):
    assert _status(_early(cutoff)) == status


def test_series():
    x = json.loads(PILOT)
    latest = json.dumps(dict(x, revision=2, cutoff="2025-08-01")).encode()
    for files in permutations([PILOT, latest, PILOT]):
        assert _select(*files) == _select(latest)
    for mutation in [PILOT.replace(b'"revision": 1', b'"revision": 2, "revision": 1'),
                     json.dumps(dict(x, policy="other")).encode(), json.dumps(dict(x, revision=2**53)).encode(),
                     PILOT.replace(b'"leads": 120', b'"leads": 120.0'),
                     PILOT.replace(b'"leads": 120', b'"leads": 12e1')]:
        assert _select(PILOT, latest, mutation) == ("selected", 2, set(), {sha256(mutation).hexdigest()})
    assert _select(PILOT, PILOT + b" ") == ("conflict", None, {1}, set())
    third = json.dumps(dict(x, revision=3)).encode()
    assert _select(PILOT, latest, third) == ("conflict", 2, {3}, set())
    other = json.dumps(dict(x, batch="OTHER", revision=4)).encode()
    assert _select(PILOT, other) == ("concurrent", None, {1, 4}, set())


def present(n, d):
    if not d:
        return "undefined"
    units, remainder = divmod(abs(n) * 100, d)
    units += 2 * remainder >= d
    sign = "-" if n < 0 and units else ""
    return f"{sign}{units // 100}.{units % 100:02}"


def test_pilot():
    x = json.loads(PILOT)
    assert _status(x) == "restricted"
    for mode, expected in [("primary", [2500, 17500, -3500]), ("split", [2500, 5000, 9000]),
                           ("without_largest", [2500, -7500, -3500])]:
        balances = []
        for r in x["rows"]:
            c = r["d180"][mode]
            balances.append(c["received"] - c["deductions"] - r["media"] - r["other"])
        assert balances == [v * 100 for v in expected]
    assert [Fraction(r["media"], r["d30"]["milestones"]) for r in x["rows"]] == [100000, 50000, 75000]
    assert [Fraction(r["media"] + r["other"], r["d30"]["milestones"])
            for r in x["rows"]] == [125000, 62500, 87500]
    assert present(16500 * 100, 48000) == "34.38"
    assert present(-8500 * 100, 13000) == "-65.38"
    assert present(-100, 4000) == "-0.03"
    assert present(-1, 1000) == "0.00"
    assert present(201, 200) == "1.01"
    assert present(1, 0) == "undefined"


@pytest.mark.parametrize("case", [
    "wrong_other", "transfer", "duplicate", "negative", "non_integer", "unknown", "future",
    "too_many", "wrong_split", "partial_split", "double_removal", "no_removal", "wrong_status",
    "wrong_bridge", "outside_with_split", "extra", "unmatched", "no_leads_cash", "wrong_basis",
    "missing_campaign", "early_control", "incomplete_stress", "positive_unmatched",
])
def test_inconsistent_examples(case):
    x = json.loads(PILOT)
    a, b, c = x["rows"]
    match case:
        case "wrong_other":
            b["other"] += 1800000
        case "transfer":
            a["media"], b["media"] = 1200000, 0
        case "duplicate":
            x["rows"].append(deepcopy(c))
        case "negative":
            a["leads"] = -1
        case "non_integer":
            a["media"] = 600000.5
        case "unknown":
            a["campaign"] = "UNKNOWN"
        case "future":
            x["cutoff"] = "2025-07-29"
        case "too_many":
            b["d30"]["milestones"] = 21
        case "wrong_split":
            b["d180"]["split"]["received"] += 1
        case "partial_split":
            b["d180"]["split"] = None
        case "double_removal":
            a["d180"]["without_largest"] = dict(received=0, deductions=0)
        case "no_removal":
            b["d180"]["without_largest"] = b["d180"]["primary"]
        case "wrong_status":
            x["stress_status"] = "unavailable"
        case "wrong_bridge":
            x["bridge"]["outside_received"] = 1
        case "outside_with_split":
            x["bridge"]["cross_scope_deals"] = x["bridge"]["outgoing_deals"] = 1
        case "extra":
            a["name"] = "FORBIDDEN"
        case "unmatched":
            x["media_controls"] *= 2
        case "no_leads_cash":
            b.update(leads=0, d30=dict(milestones=0, qualified=0))
        case "wrong_basis":
            x["basis"] = "net"
        case "missing_campaign":
            x["campaign_controls"].pop()
        case "early_control":
            x = _early("2025-07-29")
            x["cash_control"] = dict(received=0, deductions=0)
        case "incomplete_stress":
            x["rows"][0]["d180"] = None
            x["stress_status"] = "pending"
        case "positive_unmatched":
            x["media_controls"].append(dict(channel="META", account="EMPTY", total=1))
    if case in {"wrong_split", "partial_split", "double_removal", "no_removal", "wrong_status",
                "wrong_bridge", "outside_with_split"}:
        assert _status(x) == "divergent180"
    else:
        with pytest.raises(AssertionError):
            _status(x)


def test_external_revision():
    raw = (DATA / "revisao-externa.json").read_bytes()
    assert _select(PILOT, raw) == _select(raw, PILOT) == _select(raw)
    x = json.loads(raw)
    assert _status(x) == "restricted"
    assert all(r["d180"]["split"] is not None for r in x["rows"])
    assert x["cash_control"]["received"] == 4800000
    assert x["bridge"]["outside_received"] == 900000


def test_absent_zero_and_reversal():
    x = json.loads(PILOT)
    x["media_controls"].append(dict(channel="META", account="EMPTY", total=0))
    x["stress_status"] = "unavailable"
    for r in x["rows"]:
        r["d180"]["without_largest"] = None
    assert _status(x) == "restricted"
    x.update(stress_status="no_positive", cash_control=dict(received=0, deductions=0))
    for r in x["rows"]:
        r.update(leads=0, d30=dict(milestones=0, qualified=0))
        r["d180"] = dict(primary=dict(received=0, deductions=0), split=None,
                         without_largest=dict(received=0, deductions=0))
    assert _status(x) == "restricted"
    x["rows"][0]["leads"] = 1
    x["rows"][0]["d180"]["primary"]["deductions"] = x["cash_control"]["deductions"] = 10000
    assert _status(x) == "divergent180"
    x["rows"][0]["d180"]["without_largest"]["deductions"] = 10000
    assert _status(x) == "restricted"


def test_financial_difference_and_documented_release_boundary():
    x = json.loads(PILOT)
    b = x["rows"][1]["d180"]
    assert [b["primary"][k] - b["without_largest"][k] for k in ("received", "deductions")] == [3500000, 1000000]
    contract = (DATA / "README.md").read_text(encoding="utf-8")
    assert "suppressed" in contract and "Sem política aprovada, nenhuma divulgação" in contract


def test_unknown_and_no_lead_spend():
    x = json.loads(PILOT)
    c = x["rows"][2]
    c.update(leads=0, d30=dict(qualified=0, milestones=0))
    for r in x["rows"]:
        r["d180"]["split"] = None
    assert _status(x) == "restricted"
    assert c["media"] == 300000
    unknown = dict(channel="UNKNOWN", account="UNKNOWN", campaign="UNKNOWN")
    x["rows"].append(dict(c, **unknown, leads=1, media=0, other=0))
    x["campaign_controls"].append(dict(**unknown, media=0, other=0))
    x["media_controls"].append(dict(channel="UNKNOWN", account="UNKNOWN", total=0))
    assert _status(x) == "restricted"
    x["rows"][-1]["media"] = x["campaign_controls"][-1]["media"] = x["media_controls"][-1]["total"] = 1
    with pytest.raises(AssertionError):
        _status(x)


def test_odd_cents_split_once_per_deal():
    def allocate(parts):
        other = sum(parts) // 2
        return sum(parts) - other, other

    assert allocate([100, 34901]) == (17501, 17500)
    assert allocate([101, 101]) == (101, 101)
    assert sum(allocate([part])[0] for part in [101, 101]) != allocate([101, 101])[0]


def test_process_all_terminal_paths():
    root = ElementTree.parse(DOCS / "bpmn/outcomes.bpmn")
    process = root.find("{*}process")
    edges = {}
    for f in process.findall("{*}sequenceFlow"):
        edges.setdefault(f.get("sourceRef"), []).append(f.get("targetRef"))

    def paths(node, path=()):
        assert node not in path
        if node not in edges:
            yield path + (node,)
        for target in edges.get(node, []):
            yield from paths(target, path + (node,))

    routes = list(paths("Batch"))
    assert len(routes) == 7
    assert ("Batch", "Check", "Valid", "Series", "SeriesStop", "SeriesEnd") in routes
    assert {p[-1] for p in routes} == {e.get("id") for e in process.findall("{*}endEvent")}
    for path in routes:
        assert ("Provisional" in path) == ("Mature" in path)
        assert path.count("Report") == int(path[-1] == "Done")
        assert ("Decision" in path) == (path[-1] == "Done")


@pytest.mark.parametrize("field", ["cash_control", "bridge"])
def test_missing_control_requires_pending(field):
    x = json.loads(PILOT)
    x[field] = None
    with pytest.raises(AssertionError):
        _status(x)
    x["stress_status"] = "pending"
    for row in x["rows"]:
        row["d180"].update(split=None, without_largest=None)
    assert _status(x) == "missing180"


def test_outgoing_deal_blocks_split_only():
    x = json.loads(PILOT)
    x["bridge"].update(cross_scope_deals=1, outgoing_deals=1)
    assert _status(x) == "divergent180"
    for row in x["rows"]:
        row["d180"]["split"] = None
    assert _status(x) == "restricted"


def test_conflicting_variants_block_in_every_order():
    x = json.loads(PILOT)
    second = json.dumps(dict(x, revision=2)).encode()
    third = json.dumps(dict(x, revision=3)).encode()
    for files in permutations([PILOT, second, second + b" ", third]):
        assert _select(*files) == ("conflict", 1, {2, 3}, set())
    x["revision"] = 3
    x["rows"][0]["other"] += 1
    bad = json.dumps(x).encode()
    assert _select(PILOT, second, bad) == ("selected", 2, set(), {sha256(bad).hexdigest()})
    assert _select(bad) == ("rejected", None, set(), {sha256(bad).hexdigest()})


def test_single_protected_receipt():
    root = ElementTree.parse(DOCS / "bpmn/outcomes.bpmn")
    assert "interna" in root.find(".//*[@id='Provisional']").get("name")
    assert "supressão" in root.find(".//*[@id='Report']").get("name")
    contract = (DATA / "README.md").read_text(encoding="utf-8")
    assert '{"status":"suppressed"}' in contract
    assert "calc_revision=1" in contract
    assert "divergent180" in contract


def test_zero_leads_rule_still_applies_when_another_row_is_pending():
    data = json.loads(PILOT)
    data["rows"][0].update(leads=0, d30=dict(qualified=0, milestones=0))
    data["rows"][1]["d180"] = None
    data["stress_status"] = "pending"
    for row in data["rows"]:
        if row["d180"]:
            row["d180"].update(split=None, without_largest=None)
    with pytest.raises(AssertionError):
        _status(data)


@pytest.mark.parametrize("field", ["media_controls", "campaign_controls"])
def test_unmatched_zero_control_requires_consistent_unknown_identity(field):
    data = json.loads(PILOT)
    if field == "media_controls":
        data[field].append(dict(channel="META", account="UNKNOWN", total=0))
    else:
        data[field].append(dict(data[field][0], campaign="UNKNOWN", media=0, other=0))
    with pytest.raises(AssertionError):
        _status(data)


def test_missing_d30_has_priority_over_full_financial_window():
    data = json.loads(PILOT)
    data["rows"][0]["d30"] = None
    assert _status(data) == "missing30"


@pytest.mark.parametrize("single_front", [True, False])
def test_split_preserves_primary_minimum_and_single_front(single_front):
    data = json.loads(PILOT)
    _, b, c = data["rows"]
    if single_front:
        c["front"] = "purchase"
    else:
        b["d180"]["split"] = dict(received=0, deductions=0)
        c["d180"]["split"] = b["d180"]["primary"].copy()
    assert _status(data) == "divergent180"


def test_no_bridge_without_opportunities():
    data = _early("2025-07-30")
    for row in data["rows"]:
        row.update(leads=0, d30=dict(qualified=0, milestones=0))
    data["bridge"] = json.loads(PILOT)["bridge"]
    data["bridge"]["late_received"] = 1
    with pytest.raises(AssertionError):
        _status(data)


def _receipt(raw, *, finance):
    data = _admit(raw)
    if not finance:
        return {"status": "suppressed"}
    rows = data["rows"]
    status = _status(data)
    receipt = {k: data[k] for k in (
        "tenant", "source", "cohort", "version", "policy", "basis", "batch", "revision", "cutoff"
    )}
    coverage = {k: sum(row[k] is not None for row in rows) for k in ("d30", "d180")}
    missing = [i for i, row in enumerate(rows) if row["d30"] is None or row["d180"] is None]
    reason = [] if status == "restricted" else [status]
    if status == "restricted" and any(data["bridge"][k] for k in (
        "outside_received", "outside_deductions", "late_received", "late_deductions"
    )):
        reason.append("excluded_cash")
    unknown = None
    if status == "restricted":
        unknown = {field: sum(row["d180"]["primary"][field] for row in rows
                              if row["channel"] == "UNKNOWN") for field in ("received", "deductions")}
    return dict(receipt, sha256=sha256(raw).hexdigest(), calc_revision=1, scope="finance",
                coverage=dict(coverage, total=len(rows)), status=status, reason=reason,
                missing_rows=missing, ranking_suspended=bool(reason), unknown_cash=unknown)


def test_receipt_projection():
    second = (DATA / "revisao-externa.json").read_bytes()
    assert _receipt(second, finance=False) == _receipt(PILOT, finance=False) == {"status": "suppressed"}
    normal = _receipt(PILOT, finance=True)
    assert normal["coverage"] == {"total": 3, "d30": 3, "d180": 3}
    assert normal["sha256"] == sha256(PILOT).hexdigest() and not normal["ranking_suspended"]
    external = _receipt(second, finance=True)
    assert external["ranking_suspended"] and external["reason"] == ["excluded_cash"]
    x = json.loads(PILOT)
    x["rows"][0]["d30"] = None
    partial = _receipt(json.dumps(x).encode(), finance=True)
    assert partial["missing_rows"] == [0] and partial["reason"] == ["missing30"]
    assert partial["unknown_cash"] is None and partial["coverage"]["d30"] == 2


def test_unknown_cash_is_not_media_return():
    data = json.loads(PILOT)
    row = data["rows"][0]
    identity = dict(channel="UNKNOWN", account="UNKNOWN", campaign="UNKNOWN")
    row.update(identity, media=0, other=0)
    data["campaign_controls"][0].update(identity, media=0, other=0)
    data["media_controls"][0]["total"] -= 600000
    data["media_controls"].append(dict(channel="UNKNOWN", account="UNKNOWN", total=0))
    assert _receipt(json.dumps(data).encode(), finance=True)["unknown_cash"] == {
        "received": 1300000, "deductions": 300000
    }
