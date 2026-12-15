"""Independent Meta Graph Insights reference harness for 7B verification (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import http.client
import re
import time
from typing import Any, Final
from urllib.parse import quote, urlsplit

from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs, loads_strict_json
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.contracts.schemas import (
    CanonicalQueryContract,
    CollectionResult,
    RetrievalContext,
    TransportOutcome,
)
from smart_ads.ports.provider import (
    AdmittedProviderCall,
    ExternalIOCounters,
    ProviderObservationBatch,
    SanitizedMetricObservation,
    SanitizedResourceObservation,
)
from smart_ads.reconciliation.bundle_native import NativeRequestProjection
from smart_ads.reconciliation.bundle_reconcile import Reconciliation7BResult, reconcile_7b_fact_sets
from tools.readiness_ops.pipeboard_transport import ZeroizableCredentialHandle, _read_resp_with_deadline

_LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset({"127.0.0.1", "localhost", "::1"})
_API_VER_RE: Final[re.Pattern[str]] = re.compile(r"\Av[0-9]+(?:\.[0-9]+)*\Z")
_ACCOUNT_ID_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9A-Za-z_]{3,64}\Z")
_METRIC_MAP: Final[dict[str, str]] = {
    "metric:clicks_v1": "clicks",
    "metric:impressions_v1": "impressions",
    "metric:spend_v1": "spend",
}


def _validate_meta_url(base_url: str, *, allow_insecure_loopback_http: bool) -> tuple[str, str, int | None, str]:
    if type(base_url) is not str or not base_url:
        raise ClosedValidationError("meta_reference: base_url must be non-empty str")
    if type(allow_insecure_loopback_http) is not bool:
        raise ClosedValidationError("meta_reference: allow_insecure_loopback_http must be bool")
    try:
        parsed = urlsplit(base_url)
        port = parsed.port
    except ValueError:
        raise ClosedValidationError("meta_reference: invalid base_url") from None
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise ClosedValidationError("meta_reference: userinfo, query, and fragment forbidden")
    host = parsed.hostname
    if not host or parsed.scheme not in {"https", "http"}:
        raise ClosedValidationError("meta_reference: unsupported scheme or host")
    if parsed.scheme == "http" and not (allow_insecure_loopback_http and host in _LOOPBACK_HOSTS):
        raise ClosedValidationError("meta_reference: https required for non-loopback endpoint")
    prefix = parsed.path.rstrip("/")
    if ".." in prefix.split("/"):
        raise ClosedValidationError("meta_reference: invalid path prefix")
    return parsed.scheme, host, port, prefix


@dataclass(frozen=True, slots=True)
class MetaReferenceConfig:
    """Configuration for ``MetaReferenceHarness``."""

    base_url: str
    selected_meta_api_version: str = "v21.0"
    allow_insecure_loopback_http: bool = False
    max_response_bytes: int = 2 * 1024 * 1024

    def __post_init__(self) -> None:
        _validate_meta_url(self.base_url, allow_insecure_loopback_http=self.allow_insecure_loopback_http)
        if type(self.selected_meta_api_version) is not str or _API_VER_RE.fullmatch(self.selected_meta_api_version) is None:
            raise ClosedValidationError("meta_reference: invalid selected_meta_api_version")
        if type(self.max_response_bytes) is not int or not (1024 <= self.max_response_bytes <= 8 * 1024 * 1024):
            raise ClosedValidationError("meta_reference: max_response_bytes out of bounds")


def _decimal_minor_units(raw_spend: object) -> str:
    if type(raw_spend) is not str or not raw_spend or any(ch.isspace() for ch in raw_spend):
        raise ClosedValidationError("meta_reference: spend must be canonical string")
    try:
        dec = Decimal(raw_spend)
    except InvalidOperation:
        raise ClosedValidationError("meta_reference: malformed spend decimal") from None
    if not dec.is_finite() or dec < 0:
        raise ClosedValidationError("meta_reference: non-finite or negative spend")
    scaled = dec * Decimal("100")
    if scaled != scaled.to_integral_value():
        raise ClosedValidationError("meta_reference: spend precision exceeds 2 decimal places")
    return str(int(scaled))


def _nonneg_int_str(raw_val: object, *, field_name: str) -> str:
    if type(raw_val) is not str or not raw_val.isdigit():
        raise ClosedValidationError(f"meta_reference: {field_name} must be ASCII digits string")
    return str(int(raw_val))


class MetaReferenceHarness:
    """Independent Meta Graph Insights reference client and 7B comparator."""

    def __init__(self, config: MetaReferenceConfig) -> None:
        if type(config) is not MetaReferenceConfig:
            raise ClosedValidationError("meta_reference: expected MetaReferenceConfig")
        self._config = config
        self._scheme, self._host, self._port, self._prefix = _validate_meta_url(
            config.base_url, allow_insecure_loopback_http=config.allow_insecure_loopback_http
        )

    def project_native_request(
        self, call: AdmittedProviderCall, *, resource_refs: Sequence[str], currency: str = "BRL"
    ) -> NativeRequestProjection:
        """Build the redacted ``native_request_projection/v1`` without provider IDs or secrets."""
        if type(call) is not AdmittedProviderCall:
            raise ClosedValidationError("meta_reference: expected AdmittedProviderCall")
        q = call.canonical_query
        native_metrics = tuple(sorted(_METRIC_MAP[m] for m in q.metric_semantic_refs))
        ver = self._config.selected_meta_api_version
        return NativeRequestProjection(
            endpoint=f"/{ver}/act/insights",
            http_method="GET",
            endpoint_version_ref=f"api-version:{ver}",
            resource_refs=tuple(sorted(resource_refs)),
            date_range=q.date_range,
            resource_level=q.resource_level,
            metrics=native_metrics,
            breakdowns=(),
            pagination="single_page",
            currency=currency,
            attribution_omission_state="omitted",
        )

    def fetch_reference_batch(
        self,
        call: AdmittedProviderCall,
        *,
        account_id: str,
        credential: ZeroizableCredentialHandle,
        deadline_seconds: int,
        provider_id_to_resource_ref: Mapping[str, str],
        retrieved_at_utc: str,
        currency: str = "BRL",
    ) -> tuple[NativeRequestProjection, ProviderObservationBatch]:
        """Fetch raw Graph Insights, verify bounds, and project to ``ProviderObservationBatch``."""
        if type(account_id) is not str or _ACCOUNT_ID_RE.fullmatch(account_id) is None:
            raise ClosedValidationError("meta_reference: invalid account_id")
        if type(credential) is not ZeroizableCredentialHandle:
            raise ClosedValidationError("meta_reference: expected ZeroizableCredentialHandle")
        if type(deadline_seconds) is not int or not (1 <= deadline_seconds <= 300):
            raise ClosedValidationError("meta_reference: invalid deadline_seconds")
        projection = self.project_native_request(
            call, resource_refs=tuple(provider_id_to_resource_ref.values()), currency=currency
        )
        raw = self._get_insights_bytes(call, account_id=account_id, projection=projection, credential=credential, deadline_seconds=deadline_seconds)
        batch = _parse_meta_insights_json(
            raw,
            call=call,
            id_map=provider_id_to_resource_ref,
            retrieved_at_utc=retrieved_at_utc,
            currency=currency,
            api_version=self._config.selected_meta_api_version,
        )
        return projection, batch

    def _get_insights_bytes(
        self,
        call: AdmittedProviderCall,
        *,
        account_id: str,
        projection: NativeRequestProjection,
        credential: ZeroizableCredentialHandle,
        deadline_seconds: int,
    ) -> bytes:
        deadline = time.monotonic() + float(deadline_seconds)
        auth_val = credential.reveal_header_value()
        tr = canonicalize_jcs({"since": call.canonical_query.date_range.start_date, "until": call.canonical_query.date_range.end_date}).decode("utf-8")
        qs = (
            f"level={projection.resource_level}&fields=campaign_id,date_start,{','.join(projection.metrics)}"
            f"&time_increment=1&time_range={quote(tr, safe='')}"
        )
        path = f"{self._prefix}/{self._config.selected_meta_api_version}/act_{account_id}/insights?{qs}"
        conn: http.client.HTTPConnection | None = None
        try:
            timeout = max(0.05, deadline - time.monotonic())
            conn = (
                http.client.HTTPSConnection(self._host, self._port, timeout=timeout)
                if self._scheme == "https"
                else http.client.HTTPConnection(self._host, self._port, timeout=timeout)
            )
            conn.request("GET", path, headers={"Accept": "application/json", "Authorization": auth_val})
            resp = conn.getresponse()
            raw = _read_resp_with_deadline(resp, deadline=deadline, max_bytes=self._config.max_response_bytes)
            if int(resp.status) != 200:
                raise ClosedValidationError(f"meta_reference: unexpected HTTP status {resp.status}")
            return raw
        except ClosedValidationError:
            raise
        except Exception as exc:  # noqa: BLE001 - never leak endpoint URL, host, token, or account id
            raise ClosedValidationError(f"meta_reference: request failed ({type(exc).__name__})") from None
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:  # noqa: BLE001
                    pass

    def reconcile_candidate_vs_reference(
        self,
        *,
        candidate_result: CollectionResult,
        reference_result: CollectionResult,
        tolerance_profiles: Mapping[str, Mapping[str, Any]],
        gate3_selection_locator: ArtifactLocator,
        canonical_query_contract: CanonicalQueryContract,
        authorized_certification_scope: str,
        migration_run_context_locator: ArtifactLocator,
    ) -> Reconciliation7BResult:
        """Execute deterministic 7B reconciliation over verified candidate vs reference results."""
        return reconcile_7b_fact_sets(
            candidate_result=candidate_result,
            reference_result=reference_result,
            tolerance_profiles=tolerance_profiles,
            gate3_selection_locator=gate3_selection_locator,
            canonical_query_contract=canonical_query_contract,
            authorized_certification_scope=authorized_certification_scope,
            migration_run_context_locator=migration_run_context_locator,
        )


def _parse_meta_insights_json(
    raw: bytes,
    *,
    call: AdmittedProviderCall,
    id_map: Mapping[str, str],
    retrieved_at_utc: str,
    currency: str,
    api_version: str,
) -> ProviderObservationBatch:
    doc = loads_strict_json(raw)
    if not isinstance(doc, dict) or not isinstance(doc.get("data"), list):
        raise ClosedValidationError("meta_reference: expected JSON object with 'data' array")
    resources: list[SanitizedResourceObservation] = []
    seen_pairs: set[tuple[str, str]] = set()
    for row in doc["data"]:
        if not isinstance(row, dict):
            raise ClosedValidationError("meta_reference: data element must be JSON object")
        cid, mdate = row.get("campaign_id"), row.get("date_start")
        if type(cid) is not str or cid not in id_map or type(mdate) is not str:
            raise ClosedValidationError("meta_reference: unmapped campaign_id or invalid date_start")
        res_ref = id_map[cid]
        if (res_ref, mdate) in seen_pairs:
            raise ClosedValidationError("meta_reference: duplicate observation pair")
        seen_pairs.add((res_ref, mdate))
        metrics = tuple(_convert_metric(metric_ref, row, currency=currency) for metric_ref in call.canonical_query.metric_semantic_refs)
        resources.append(SanitizedResourceObservation(res_ref, mdate, metrics))
    ctx = RetrievalContext(retrieved_at_utc, "observation:meta-ref-01", f"meta-reference:{api_version}", "phase1-v1")
    t_out = TransportOutcome(True, 200, True, True, False, True, False, False, False, False, False)
    return ProviderObservationBatch((), ctx, t_out, tuple(resources), (), ExternalIOCounters(0, 0, 1, 1))


def _convert_metric(metric_ref: str, row: Mapping[str, Any], *, currency: str) -> SanitizedMetricObservation:
    field = _METRIC_MAP[metric_ref]
    if field not in row or row[field] is None:
        return SanitizedMetricObservation(metric_ref, "missing", None, None, None, None)
    if metric_ref == "metric:spend_v1":
        return SanitizedMetricObservation(metric_ref, "observed", "int64_minor_currency", _decimal_minor_units(row[field]), "minor_currency", currency)
    return SanitizedMetricObservation(metric_ref, "observed", "int64_count", _nonneg_int_str(row[field], field_name=field), "count", None)
