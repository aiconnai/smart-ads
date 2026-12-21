"""NON-PRODUCTION. Single-day Pipeboard MCP versus Meta Graph fixture diagnostic."""
from smart_ads.adapters.pipeboard.reducer import META_CAMPAIGN_ID_RE, parse_campaign_row_metrics
from smart_ads.adapters.pipeboard.wire import _validate_paging_object, parse_pipeboard_mcp_result
from smart_ads.contracts.jcs import loads_strict_json
from smart_ads.contracts.schemas import CanonicalQueryContract
from smart_ads.reconciliation.bundle_native import NativeRequestProjection
from smart_ads.reconciliation.bundle_reconcile import binding_members, resolve_profiles
from smart_ads.reconciliation.tolerance import ComparisonSide, compare_sides
from tools.readiness_ops.meta_reference_harness import _ACCOUNT_ID_RE, _check_paging_single_page, _convert_metric


def _require(ok):
    if not ok:
        raise ValueError("incompatible provider evidence")


def _projection(side, query, refs, version, endpoint):
    native = NativeRequestProjection.from_dict(side["projection"])
    _require(side["canonical_query_digest"] == query.canonical_query_digest)
    _require(side["timezone"] == query.reporting_timezone and side["account"] == query.account_ref)
    _require(native.endpoint == f"/{version}/{endpoint}" and native.http_method == "GET")
    _require(native.endpoint_version_ref == f"api-version:{version}")
    _require(native.resource_refs == tuple(sorted(refs.values())))
    _require(native.date_range == query.date_range and native.resource_level == query.resource_level == "campaign")
    _require(native.currency == query.currency == "BRL" and native.pagination == query.pagination_semantics)
    _require(native.metrics == ("clicks", "impressions", "spend") and native.breakdowns == query.breakdowns == ())
    _require(native.attribution_omission_state == "omitted")


def _index(rows, ids, day, account_id):
    indexed = {}
    for row in rows:
        _require(set(row) <= {"campaign_id", "account_id", "date_start", "date_stop", "impressions", "clicks", "spend"})
        key = row["campaign_id"]
        _require(META_CAMPAIGN_ID_RE.fullmatch(key) is not None)
        _require(key in ids and key not in indexed)
        _require(row["date_start"] == row["date_stop"] == day)
        _require(row.get("account_id", account_id) == account_id)
        indexed[key] = row
    _require(set(indexed) == set(ids))
    return indexed


def _observations(batch, day, ids):
    if batch is None:
        return None
    observations = {}
    for resource in batch.resource_observations:
        _require(resource.metric_date == day and resource.resource_ref not in observations)
        values = {}
        for item in resource.metric_observations:
            _require(item.metric_semantic_ref not in values)
            values[item.metric_semantic_ref] = ComparisonSide(
                item.presence_status, item.value_type, item.raw_numeric_value, item.unit, item.currency)
        observations[resource.resource_ref] = values
    _require(set(observations) == set(ids.values()))
    return observations


def _compare(metrics, graph, profiles, observed):
    if observed is not None:
        _require(set(observed) == set(profiles))
    for metric, field in (("metric:clicks_v1", "clicks"), ("metric:impressions_v1", "impressions"),
                          ("metric:spend_v1", "spend_minor")):
        meta = _convert_metric(metric, graph, currency="BRL")
        ref = ComparisonSide(meta.presence_status, meta.value_type, meta.raw_numeric_value, meta.unit, meta.currency)
        money = field == "spend_minor"
        cand = ComparisonSide("observed", "int64_minor_currency" if money else "int64_count",
                              str(metrics[field]), "minor_currency" if money else "count", "BRL" if money else None)
        if observed is not None:
            _require(observed[metric] == cand)
        result = compare_sides(cand, ref, profiles[metric][0], canonical_metric_ref=metric)
        _require(result.metric_verification_status == "VERIFIED")


def assess_pair(*, query, profiles, gate3, run, scope, ids, account_id, version, candidate, reference, batch=None):
    """Use trusted query, bindings, ID mapping and profiles. Never issue a certificate."""
    report = dict(scope="offline_provider_equivalence", effect_authorized=False, status="BLOCKED")
    try:
        query = CanonicalQueryContract.from_dict(query.to_dict())
        day = query.date_range.start_date
        _require(day == query.date_range.end_date and query.ad_platform_ref == "meta")
        _require(bool(ids) and len(ids) == len(set(ids.values())))
        _require(type(account_id) is str and _ACCOUNT_ID_RE.fullmatch(account_id) is not None)
        _projection(candidate, query, ids, version, "insights")
        _projection(reference, query, ids, version, "act/insights")
        binding = binding_members(gate3_selection_locator=gate3, canonical_query_digest=query.canonical_query_digest,
                                  authorized_certification_scope=scope, migration_run_context_locator=run)
        resolved = resolve_profiles(profiles, binding)
        _require(set(query.metric_semantic_refs) == set(resolved))
        report["stage"] = "response"
        mcp = candidate["result"]
        rows = parse_pipeboard_mcp_result(mcp)[2]
        pipe = _index(rows, ids, day, account_id)
        graph = loads_strict_json(reference["body"])
        _check_paging_single_page(graph)
        if "paging" in graph:
            _validate_paging_object(graph["paging"])
        meta = _index(graph["data"], ids, day, account_id)
        report["stage"] = "metrics"
        observations = _observations(batch, day, ids)
        for key, row in pipe.items():
            metrics = parse_campaign_row_metrics(row).to_reducer_record()
            _compare(metrics, meta[key], resolved, observations[ids[key]] if observations is not None else None)
        report.update(status="PASS", stage="complete", canonical_query_digest=query.canonical_query_digest)
    except Exception:
        report.setdefault("stage", "projection")
    return report
