"""Financial controls and one restricted projection of a selected synthetic snapshot."""
from collections import defaultdict
from fractions import Fraction

from .admission import DIMENSIONS, SERIES

CASH = ("received", "deductions")
SCENARIOS = ("primary", "split", "without_largest")


def _cash(rows, mode):
    return {k: sum(r["d180"][mode][k] for r in rows) for k in CASH}


def _diagnostics(data):
    rows, bridge = data["rows"], data["bridge"]
    outgoing = bridge["outgoing_deals"]
    outside = bridge["outside_received"] or bridge["outside_deductions"]
    if bridge["cross_scope_deals"] < outgoing + bool(outside):
        yield "bridge_counts"
    one_front = len({r["front"] for r in rows if r["leads"]}) == 1
    if _cash(rows, "primary") != data["cash_control"]:
        yield "primary_control"
    if any(r["d180"]["split"] for r in rows):
        if outgoing or not all(r["d180"]["split"] for r in rows):
            yield "split_scope"
        elif _cash(rows, "split") != data["cash_control"]:
            yield "split_control"
    changed = 0
    stress = data["stress_status"]
    for index, row in enumerate(rows):
        block = row["d180"]
        primary, split, reduced = (block[m] for m in SCENARIOS)
        if split and (any(2 * split[k] < primary[k] for k in CASH) or (one_front and split != primary)):
            yield f"split_allocation:{index}"
        if stress == "unavailable":
            if reduced is not None:
                yield f"unexpected_reduction:{index}"
        elif reduced is None:
            yield f"missing_reduction:{index}"
        elif stress == "no_positive":
            if reduced != primary or primary["received"] > primary["deductions"]:
                yield f"no_positive:{index}"
        elif reduced != primary:
            changed += 1
            gross, expense = (primary[k] - reduced[k] for k in CASH)
            if not gross > expense >= 0:
                yield f"invalid_reduction:{index}"
    if stress == "removed" and changed != 1:
        yield "removal_count"


def _status(data, age):
    rows = data["rows"]
    if any(r["d30"] is None for r in rows):
        return ("wait30" if age < 30 else "missing30"), []
    if data["stress_status"] == "pending":
        missing = [k for k in ("cash_control", "bridge") if data[k] is None]
        return ("wait180" if age < 180 else "missing180"), missing
    errors = list(_diagnostics(data))
    return ("divergent180" if errors else "restricted"), errors


def _decimal(n, d=100):
    if not d:
        return "undefined"
    q, rem = divmod(abs(n) * 100, d)
    q += 2 * rem >= d
    return ("-" if n < 0 and q else "") + f"{q // 100}.{q % 100:02d}"


def _cost(row):
    return row["media"] + row["other"]


def _balance(cash, cost):
    return cash["received"] - cash["deductions"] - cost


def _metrics(rows, modes):
    media = sum(r["media"] for r in rows)
    cost = sum(map(_cost, rows))
    result = dict(media=_decimal(media), other=_decimal(cost - media), acquisition=_decimal(cost))
    signs = set()
    for mode in modes:
        cash = _cash(rows, mode)
        balance = _balance(cash, cost)
        signs.add((balance > 0) - (balance < 0))
        result[mode] = dict(received=_decimal(cash["received"]), deductions=_decimal(cash["deductions"]),
                            contribution=_decimal(balance + cost), balance=_decimal(balance),
                            margin_pct=_decimal(balance * 100, cash["received"]))
    if modes:
        result["sign_change"] = len(signs) > 1
    return result


def _line(row, d30_ready, modes):
    line = {k: row[k] for k in DIMENSIONS}
    line.update(_metrics([row], modes), rank={})
    if d30_ready:
        count = row["d30"]["milestones"]
        line.update(row["d30"], leads=row["leads"], cpl=_decimal(row["media"], 100 * row["leads"]),
                    media_per_milestone=_decimal(row["media"], 100 * count),
                    cost_per_milestone=_decimal(_cost(row), 100 * count))
    return line


def _order_changed(primary, other):
    # Compare only common eligible rows. Preserve strict order and exact ties.
    distinct = sorted({(primary[i], v) for i, v in other.items()})
    return any(x >= y or a >= b for (x, a), (y, b) in zip(distinct, distinct[1:]))


def _rank(rows, lines, modes, prior):
    """Dense rank before rounding. An absent rank means there is no comparison."""
    changed = False
    prior_change = None
    previous = {}
    if prior:
        for r in prior[0]["rows"]:
            if count := r["d30"]["milestones"]:
                previous[tuple(r[k] for k in DIMENSIONS)] = (_cost(r), -Fraction(_cost(r), count))
    groups = defaultdict(list)
    for i, r in enumerate(rows):
        if r["channel"] != "UNKNOWN" and _cost(r):
            groups[r["front"], r["segment"], _cost(r)].append(i)
    for (_, _, cost), indices in groups.items():
        if len(indices) < 2:
            continue
        scores = {"d30": {i: -Fraction(cost, n) for i in indices if (n := rows[i]["d30"]["milestones"])}}
        for mode in modes:
            scores[mode] = {i: _balance(rows[i]["d180"][mode], cost) for i in indices}
        for mode, values in scores.items():
            if len(values) < 2:
                continue
            order = {v: n for n, v in enumerate(sorted(set(values.values()), reverse=True), start=1)}
            for i, v in values.items():
                lines[i]["rank"][mode] = order[v]

        if modes:
            for mode in scores.keys() - {"primary"}:
                changed |= _order_changed(scores["primary"], scores[mode])
            historical = {}
            for i in indices:
                key = tuple(rows[i][k] for k in DIMENSIONS)
                if key in previous and previous[key][0] == cost:
                    historical[i] = previous[key][1]
            if len(historical) > 1:
                prior_change = bool(prior_change or _order_changed(scores["primary"], historical))
    return changed, prior_change


def project(data, age, digest, prior):
    rows = data["rows"]
    status, errors = _status(data, age)
    complete = status == "restricted"
    d30_ready = status not in ("wait30", "missing30")
    reasons = [] if complete else [status]
    if complete and any(data["bridge"][f"{kind}_{k}"] for kind in ("late", "outside") for k in CASH):
        reasons.append("excluded_cash")
    receipt = {key: data[key] for key in (*SERIES, "batch", "revision", "cutoff")}
    coverage = {k: sum(r[k] is not None for r in rows) for k in ("d30", "d180")}
    unknown = [r for r in rows if r["channel"] == "UNKNOWN"]
    receipt.update(sha256=digest, calc_revision=1, scope="finance", status=status, reason=reasons,
                   coverage=dict(coverage, total=len(rows)), ranking_suspended=bool(reasons),
                   missing_rows=[i for i, r in enumerate(rows) if r["d30"] is None or r["d180"] is None],
                   unknown_cash=_cash(unknown, "primary") if complete else None)
    modes = [m for m in SCENARIOS if complete and rows[0]["d180"][m] is not None]
    lines = [_line(r, d30_ready, modes) for r in rows]
    totals = _metrics(rows, modes)
    result = dict(receipt=receipt, rows=lines, totals=totals, diagnostics=errors)
    result["media_status"] = "declared"
    result.update(order_change=None, previous_d30_order_change=None)
    result["previous_d30"] = ({"revision": prior[0]["revision"], "sha256": prior[1]}
                              if prior else None)
    if d30_ready:
        changes, historical = _rank(rows, lines, [] if reasons else modes, prior)
        result["previous_d30_order_change"] = historical
        result["order_change"] = bool(changes) if complete and not reasons else None
    if complete:
        result["bridge"] = data["bridge"]
        result["stress_status"] = data["stress_status"]
        result["media_attributed"] = _metrics([r for r in rows if r["channel"] != "UNKNOWN"], modes)
        affected = {(r["front"], r["segment"]) for r in rows if "without_largest" in modes
                    and r["d180"]["primary"] != r["d180"]["without_largest"]}
        for line in lines:
            line["concentration"] = ("tested" if (line["front"], line["segment"]) in affected
                                     else "inconclusive")
        result["review_required"] = bool(reasons or len(modes) < 3 or changes or historical or totals["sign_change"]
                                         or result["media_attributed"]["sign_change"] or any(line["sign_change"] for line in lines))
    return result
