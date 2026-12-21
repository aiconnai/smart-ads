import json
import pytest

from tests.unit import _bundle_7b_builders as b
from tools.readiness_ops.provider_equivalence import assess_pair


def pair_inputs(*, query=None, profiles=None, gate3=b.GATE3_LOC, run=b.RUN_LOC, scope=b.SCOPE):
    query = query or b.canonical_query()
    day = query.date_range.start_date
    common = dict(account=query.account_ref, timezone=query.reporting_timezone,
                  canonical_query_digest=query.canonical_query_digest)
    row = dict(date_start=day, date_stop=day, account_id="99887766")
    mcp = [dict(row, campaign_id="900001", clicks=101, impressions=1000, spend="500"),
           dict(row, campaign_id="900002", clicks=0, impressions=0, spend="0.0")]
    graph = [dict(row, campaign_id="900002", clicks="0", impressions="0", spend="0"),
             dict(row, campaign_id="900001", clicks="100", impressions="1000", spend="500.00")]
    native = b.native_dict(date_range=query.date_range.to_dict())
    return dict(query=query, profiles=profiles if profiles is not None else b.default_profiles(),
                gate3=gate3, run=run, scope=scope, ids={"900001": b.REF_A, "900002": b.REF_B},
                account_id="99887766", version="v21.0",
                candidate=dict(common, projection=native, result={"content": [{"type": "text", "text": json.dumps({"data": mcp})}]}),
                reference=dict(common, projection=dict(native, endpoint="/v21.0/act/insights"),
                               body=json.dumps({"data": graph}).encode()))


def test_different_wire_formats_order_and_bound_tolerance():
    args = pair_inputs()
    report = assess_pair(**args)
    assert report["status"] == "PASS", report
    assert report["effect_authorized"] is False


@pytest.mark.parametrize("side", ["candidate", "reference"])
@pytest.mark.parametrize("field,value", [
    ("timezone", "UTC"), ("account", "account:other"), ("canonical_query_digest", b.sha("e")),
    ("resource_level", "ad"), ("currency", "USD"), ("endpoint_version_ref", "api-version:v22.0"),
    ("metrics", ["impressions", "link_clicks", "spend"]), ("breakdowns", ["country"]),
    ("resource_refs", [b.REF_A]), ("pagination", "partial")])
def test_projection_mismatch(side, field, value):
    args = pair_inputs()
    obj = args[side]
    (obj if field in obj else obj["projection"])[field] = value
    assert assess_pair(**args)["status"] == "BLOCKED"


@pytest.mark.parametrize("side", ["candidate", "reference"])
@pytest.mark.parametrize("defect", ["missing", "duplicate", "page", "spend", "clicks", "impressions",
                                     "day", "account", "campaign", "absent", "precision"])
def test_response_mismatch(side, defect):
    args = pair_inputs()
    def edit(data):
        rows = data["data"]
        row = rows[0 if side == "candidate" else 1]
        if defect == "missing":
            rows.pop()
        elif defect == "duplicate":
            rows.append(row)
        elif defect == "page":
            data["paging"] = {"next": "more"}
        elif defect == "absent":
            row.pop("clicks")
        else:
            row.update({"spend": {"spend": "500.01"}, "clicks": {"clicks": "120"},
                        "impressions": {"impressions": "1001"}, "day": {"date_stop": "2026-11-11"},
                        "account": {"account_id": "87654321"}, "campaign": {"campaign_id": "999999"},
                        "precision": {"spend": "500.001"}}[defect])

    _edit_payload(args, side, edit)
    report = assess_pair(**args)
    assert report["status"] == "BLOCKED" and report["effect_authorized"] is False
    assert "900001" not in str(report)


def test_reject_profile_from_another_query():
    args = pair_inputs()
    args["profiles"][b.CLICKS] = b.profile_dict(b.CLICKS, query_digest=b.sha("e"))
    assert assess_pair(**args)["status"] == "BLOCKED"


def _edit_payload(args, side, edit):
    wire = args[side]
    mcp = side == "candidate"
    data = json.loads(wire["result"]["content"][0]["text"] if mcp else wire["body"])
    edit(data)
    if mcp:
        wire["result"]["content"][0]["text"] = json.dumps(data)
    else:
        wire["body"] = json.dumps(data).encode()


@pytest.mark.parametrize("side", ["candidate", "reference"])
@pytest.mark.parametrize("paging, expected", [
    (None, "BLOCKED"), ({"cursors": 4}, "BLOCKED"), ({"cursors": {"next": "more"}}, "BLOCKED"),
    ({"cursors": {"after": 7}}, "BLOCKED"), ({"cursors": {"after": "cursor"}}, "PASS"),
])
def test_closed_paging_contract(side, paging, expected):
    args = pair_inputs()
    _edit_payload(args, side, lambda data: data.update(paging=paging))
    assert assess_pair(**args)["status"] == expected


@pytest.mark.parametrize("account_id", ["0", "000001", "1" * 33])
def test_invalid_native_account_even_when_both_sides_agree(account_id):
    args = pair_inputs()
    args["account_id"] = account_id

    def update(data):
        for row in data["data"]:
            row["account_id"] = account_id

    for side in ("candidate", "reference"):
        _edit_payload(args, side, update)
    assert assess_pair(**args)["status"] == "BLOCKED"
