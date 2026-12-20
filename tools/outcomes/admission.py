"""Exact byte admission for the closed, synthetic Outcomes v0.1 profile."""
from calendar import monthrange
from datetime import date
import json
from pathlib import Path
import re

SCHEMA = json.loads((Path(__file__).parents[2] / "docs/outcomes/outcomes.schema.json").read_bytes())
DIMENSIONS = ("channel", "account", "campaign", "front", "segment")
SERIES = ("tenant", "source", "cohort", "version", "policy", "basis")


def require(ok: bool) -> None:
    if not ok:
        raise ValueError("rejected")


def _integer_only(token):
    raise ValueError("non_integer")


def _object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def _validate(value, spec):
    """Only the grammar used by the bundled schema, including nullable objects."""
    if "oneOf" in spec:
        obj, null = spec["oneOf"]
        if obj["type"] != "object" or null != {"type": "null"}:
            raise RuntimeError("unsupported schema")
        if value is not None:
            _validate(value, obj)
    elif "const" in spec:
        require(value == spec["const"])
    elif "enum" in spec:
        require(value in spec["enum"])
    elif spec["type"] == "object":
        require(isinstance(value, dict) and value.keys() == spec["properties"].keys())
        for name, child in spec["properties"].items():
            _validate(value[name], child)
    elif spec["type"] == "array":
        require(isinstance(value, list) and len(value) >= spec["minItems"])
        for item in value:
            _validate(item, spec["items"])
    elif spec["type"] == "integer":
        require(type(value) is int and spec["minimum"] <= value <= spec["maximum"])
    elif spec["type"] == "string":
        require(isinstance(value, str))
        if spec.get("format") == "date":
            require(date.fromisoformat(value).isoformat() == value)
        else:
            require(re.fullmatch(spec["pattern"], value) is not None)
    else:
        raise RuntimeError("unsupported schema")


def _key(item, width):
    return tuple(item[field] for field in DIMENSIONS[:width])


def _balances(controls, width, fields):
    result = {}
    for item in controls:
        key = _key(item, width)
        require(key not in result)
        amounts = [item[k] for k in fields]
        if "UNKNOWN" in key:
            require(set(key) == {"UNKNOWN"} and not any(amounts))
        result[key] = amounts
    return result


def _check_rows(data, age):
    accounts = _balances(data["media_controls"], 2, ["total"])
    campaigns = _balances(data["campaign_controls"], 3, ["media", "other"])
    require(all(k[:2] in accounts for k in campaigns))
    seen = set()
    rows = data["rows"]
    bridge = data["bridge"]
    partial = bridge is None or data["cash_control"] is None or any(r["d180"] is None for r in rows)
    require(partial == (data["stress_status"] == "pending"))
    if age < 180:
        require(bridge is None and data["cash_control"] is None)
    if bridge and not any(r["leads"] for r in rows):
        require(not any(bridge.values()))
    for row in rows:
        key = _key(row, 5)
        require(key not in seen and key[:3] in campaigns)
        seen.add(key)
        accounts[key[:2]][0] -= row["media"]
        campaigns[key[:3]][0] -= row["media"]
        campaigns[key[:3]][1] -= row["other"]
        if d30 := row["d30"]:
            require(age >= 30 and d30["milestones"] <= d30["qualified"] <= row["leads"])
        if d180 := row["d180"]:
            require(age >= 180)
            if partial:
                require(d180["split"] is None and d180["without_largest"] is None)
            if not row["leads"]:
                require(not any(any(cash.values()) for cash in d180.values() if cash))
    require(not any(map(any, accounts.values())) and not any(map(any, campaigns.values())))


def admit(raw: bytes) -> tuple[dict, int]:
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                      parse_float=_integer_only, parse_constant=_integer_only)
    _validate(data, SCHEMA)
    require(data["source"] == "synthetic")
    year, month = map(int, data["cohort"].split("-"))
    end = date(year, month, monthrange(year, month)[1])
    age = (date.fromisoformat(data["cutoff"]) - end).days
    require(age >= 0)
    _check_rows(data, age)
    return data, age
