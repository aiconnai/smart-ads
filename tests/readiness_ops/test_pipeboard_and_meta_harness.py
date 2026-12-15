"""Loopback HTTP tests for Pipeboard transport, credential zeroization, and Meta reference harness."""
from __future__ import annotations

import http.server
import json
import threading
from typing import Any

import pytest

from smart_ads.contracts import ArtifactLocator, ClosedValidationError, RetrievalContext, canonicalize_jcs
from smart_ads.contracts.schemas import AdmittedCollection, CanonicalQueryContract
from smart_ads.ports.provider import AdmittedProviderCall
from tests.unit._bundle_7b_builders import default_profiles
from tests.unit._bundle_7b_world import build_world
from tests.unit.test_pipeboard_adapter import (
    RAW_CID_A,
    RAW_CID_B,
    REF_A as PIPEBOARD_REF_A,
    _build_world as _build_pipeboard_world,
    _make_directory_and_boundary,
    _make_registry_state,
)
from tools.readiness_ops import (
    BearerCredentialPort,
    MetaReferenceConfig,
    MetaReferenceHarness,
    PipeboardHttpTransportFactory,
    PipeboardTransportConfig,
    ZeroizableCredentialHandle,
)


class _DualMockState:
    def __init__(self) -> None:
        self.pipeboard_status: int = 200
        self.pipeboard_body: bytes = b"{}"
        self.pipeboard_headers: dict[str, str] = {}
        self.meta_status: int = 200
        self.meta_body: bytes = b"{}"
        self.required_token: str = "tok-live-read-01"
        self.seen_requests: list[tuple[str, str, bytes]] = []
        self.lock = threading.Lock()


class _MockProviderServer:
    def __init__(self) -> None:
        self.state = _DualMockState()
        st = self.state

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return None

            def _send(self, code: int, body: bytes, extra: dict[str, str] | None = None) -> None:
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                req_body = self.rfile.read(length)
                with st.lock:
                    st.seen_requests.append(("POST", self.path, req_body))
                    tok, code, body, extra = st.required_token, st.pipeboard_status, st.pipeboard_body, dict(st.pipeboard_headers)
                if self.headers.get("Authorization") != f"Bearer {tok}":
                    self._send(401, b"{}")
                    return
                self._send(code, body, extra)

            def do_GET(self) -> None:
                with st.lock:
                    st.seen_requests.append(("GET", self.path, b""))
                    tok, code, body = st.required_token, st.meta_status, st.meta_body
                if self.headers.get("Authorization") != f"Bearer {tok}":
                    self._send(401, b"{}")
                    return
                self._send(code, body)

        class _Srv(http.server.ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._httpd = _Srv(("127.0.0.1", 0), _Handler)
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}"

    def __enter__(self) -> _MockProviderServer:
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)


def _live_pipeboard_fixture() -> tuple[Any, AdmittedCollection, AdmittedProviderCall]:
    _reg_state, boundary, _ports, _req, _fix_call, bundle = _build_pipeboard_world()
    admitted = bundle.admitted
    adm_loc = ArtifactLocator.for_canonical_bytes(AdmittedCollection.SCHEMA, canonicalize_jcs(admitted.to_dict()))
    res_loc = ArtifactLocator.from_digest("smart_ads/authorization_reservation_record/v1", "sha256:" + "b" * 64)
    call = AdmittedProviderCall(
        admitted_collection_locator=adm_loc,
        admitted_collection_digest=adm_loc.content_digest,
        call_side="candidate",
        driver_id=admitted.driver_id,
        driver_contract_digest=admitted.driver_contract_digest,
        canonical_query=admitted.canonical_query_contract,
        reservation_locator=res_loc,
    )
    return boundary, admitted, call


def _mcp_jsonrpc_body(rows: list[dict[str, Any]]) -> bytes:
    return canonicalize_jcs(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "content": [{"type": "text", "text": canonicalize_jcs({"data": rows}).decode("utf-8")}],
                "isError": False,
            },
        }
    )


def test_credential_handle_and_config_https_enforcement() -> None:
    cred = ZeroizableCredentialHandle(b"top-secret-bearer")
    assert isinstance(cred, BearerCredentialPort)
    assert "top-secret" not in repr(cred) and "top-secret" not in str(cred)
    assert cred.reveal_header_value() == "Bearer top-secret-bearer"
    cred.zeroize()
    cred.zeroize()
    assert cred.is_zeroized is True
    with pytest.raises(ClosedValidationError, match="already zeroized"):
        cred.reveal_header_value()
    for bad in (b"\xff\xfe", b"abc\x00def", b"abc\ndef", b"abc\rdef"):
        with pytest.raises(ClosedValidationError):
            ZeroizableCredentialHandle(bad)
    with pytest.raises(ClosedValidationError, match="https required"):
        PipeboardTransportConfig("http://pipeboard.example.com", driver_contract_digest="sha256:" + "a" * 64, allow_insecure_loopback_http=True)
    with pytest.raises(ClosedValidationError, match="https required"):
        MetaReferenceConfig("http://graph.facebook.com", allow_insecure_loopback_http=True)


def test_pipeboard_transport_wraps_canonical_wire_and_meta_harness_over_loopback() -> None:
    boundary, admitted, call = _live_pipeboard_fixture()
    rctx = RetrievalContext("2026-11-11T03:02:00.000000Z", "observation:pipeboard-01", "pipeboard-http-1", "phase1-v1")

    with _MockProviderServer() as srv:
        srv.state.pipeboard_body = _mcp_jsonrpc_body(
            [
                {"campaign_id": RAW_CID_A, "date_start": "2026-11-10", "date_stop": "2026-11-10", "clicks": "12", "impressions": "200", "spend": "34.50"},
                {"campaign_id": RAW_CID_B, "date_start": "2026-11-10", "date_stop": "2026-11-10", "clicks": "0", "impressions": "0", "spend": "0"},
            ]
        )
        srv.state.meta_body = canonicalize_jcs(
            {"data": [{"campaign_id": "raw-camp-991", "date_start": "2026-11-10", "date_stop": "2026-11-10", "impressions": "200", "clicks": "12", "spend": "34.50"}]}
        )

        pb_cfg = PipeboardTransportConfig(srv.base_url, driver_contract_digest=call.driver_contract_digest, allow_insecure_loopback_http=True)
        factory = PipeboardHttpTransportFactory(pb_cfg, boundary=boundary, admitted_resolver=lambda _loc: admitted, retrieval_context_builder=lambda _call: rctx)
        pb_cred = ZeroizableCredentialHandle(b"tok-live-read-01")
        transport = factory.build_transport(pb_cred)
        pb_batch = transport.fetch(call, deadline_seconds=5)
        pb_cred.zeroize()
        assert pb_batch.io_counters.provider_rpc_calls == 1
        obs_a = [obs for obs in pb_batch.resource_observations if obs.resource_ref == PIPEBOARD_REF_A][0]
        assert obs_a.metric_observations[2].raw_numeric_value == "3450"
        with pytest.raises(ClosedValidationError, match="already closed"):
            transport.fetch(call, deadline_seconds=5)

        wire_req = json.loads(srv.state.seen_requests[0][2].decode("utf-8"))
        assert wire_req["jsonrpc"] == "2.0" and wire_req["method"] == "tools/call"
        assert wire_req["params"]["arguments"]["object_id"] == "act_5544332211"

        # 401 and 502 return sanitized rejection batches without leaking secret token or URL
        bad_cred = ZeroizableCredentialHandle(b"secret-tok-abc")
        rej_401 = factory.build_transport(bad_cred).fetch(call, deadline_seconds=5)
        bad_cred.zeroize()
        assert rej_401.transport_outcome.http_status == 401 and rej_401.normalized_errors and rej_401.resource_observations == ()
        assert "secret-tok-abc" not in repr(rej_401) and "127.0.0.1" not in repr(rej_401)

        srv.state.pipeboard_status = 502
        ok_cred2 = ZeroizableCredentialHandle(b"tok-live-read-01")
        rej_502 = factory.build_transport(ok_cred2).fetch(call, deadline_seconds=5)
        ok_cred2.zeroize()
        assert rej_502.transport_outcome.http_status == 502 and rej_502.normalized_errors and rej_502.resource_observations == ()
        assert "tok-live-read-01" not in repr(rej_502) and "127.0.0.1" not in repr(rej_502)

        # Oversize >2 MiB classifies as truncation (network_ok=True, http_status=200, truncated_2mib=True)
        srv.state.pipeboard_status = 200
        srv.state.pipeboard_body = b"{" + (b" " * (2 * 1024 * 1024 + 50)) + b"}"
        c_big = ZeroizableCredentialHandle(b"tok-live-read-01")
        rej_big = factory.build_transport(c_big).fetch(call, deadline_seconds=5)
        c_big.zeroize()
        assert rej_big.transport_outcome.network_ok is True and rej_big.transport_outcome.http_status == 200
        assert rej_big.transport_outcome.truncated_2mib is True

        # Pre-I/O boundary mismatch sends ZERO HTTP requests
        reqs_before = len(srv.state.seen_requests)
        other_reg = _make_registry_state(snapshot_id="registry-snapshot:other-999")
        bad_factory = PipeboardHttpTransportFactory(
            pb_cfg,
            boundary=_make_directory_and_boundary(other_reg),
            admitted_resolver=lambda _loc: admitted,
            retrieval_context_builder=lambda _call: rctx,
        )
        c_pre = ZeroizableCredentialHandle(b"tok-live-read-01")
        with pytest.raises(ClosedValidationError):
            bad_factory.build_transport(c_pre).fetch(call, deadline_seconds=5)
        c_pre.zeroize()
        assert len(srv.state.seen_requests) == reqs_before

        # MetaReferenceHarness negative guards & redaction
        harness = MetaReferenceHarness(MetaReferenceConfig(srv.base_url, allow_insecure_loopback_http=True))
        meta_cred = ZeroizableCredentialHandle(b"tok-live-read-01")
        proj, ref_batch = harness.fetch_reference_batch(
            call, account_id="99887766", credential=meta_cred, deadline_seconds=5,
            provider_id_to_resource_ref={"raw-camp-991": PIPEBOARD_REF_A}, retrieved_at_utc="2026-11-11T03:02:05.000000Z",
        )
        assert proj.endpoint == "/v21.0/act/insights" and "99887766" not in proj.endpoint
        assert ref_batch.resource_observations[0].metric_observations[2].raw_numeric_value == "3450"

        for bad_spend in ("1.0000000000000000000000000001", "1e10000000", "-0.00", "١٢.٣٤"):
            srv.state.meta_body = canonicalize_jcs(
                {"data": [{"campaign_id": "raw-camp-991", "date_start": "2026-11-10", "date_stop": "2026-11-10", "clicks": "12", "spend": bad_spend}]}
            )
            with pytest.raises(ClosedValidationError):
                harness.fetch_reference_batch(
                    call, account_id="99887766", credential=meta_cred, deadline_seconds=5,
                    provider_id_to_resource_ref={"raw-camp-991": PIPEBOARD_REF_A}, retrieved_at_utc="2026-11-11T03:02:05.000000Z",
                )

        srv.state.meta_body = canonicalize_jcs(
            {"data": [{"campaign_id": "raw-camp-991", "date_start": "2026-11-10", "date_stop": "2026-11-11", "clicks": "12"}]}
        )
        with pytest.raises(ClosedValidationError, match="date_start/date_stop mismatch"):
            harness.fetch_reference_batch(
                call, account_id="99887766", credential=meta_cred, deadline_seconds=5,
                provider_id_to_resource_ref={"raw-camp-991": PIPEBOARD_REF_A}, retrieved_at_utc="2026-11-11T03:02:05.000000Z",
            )

        srv.state.meta_body = b'{"secret_key_name":"1","secret_key_name":"2"}'
        with pytest.raises(ClosedValidationError, match="invalid strict JSON response") as jexc:
            harness.fetch_reference_batch(
                call, account_id="99887766", credential=meta_cred, deadline_seconds=5,
                provider_id_to_resource_ref={"raw-camp-991": PIPEBOARD_REF_A}, retrieved_at_utc="2026-11-11T03:02:05.000000Z",
            )
        assert "secret_key_name" not in str(jexc.value)
        meta_cred.zeroize()

        world = build_world()
        rec_out = harness.reconcile_candidate_vs_reference(
            candidate_result=world.kwargs["candidate_result"],
            reference_result=world.kwargs["reference_result"],
            tolerance_profiles=default_profiles(),
            gate3_selection_locator=world.kwargs["gate3_selection"].locator,
            canonical_query_contract=CanonicalQueryContract.from_dict(world.record["canonical_query_contract"]),
            authorized_certification_scope=world.kwargs["gate3_selection"].authorized_certification_scope,
            migration_run_context_locator=world.kwargs["migration_run_context_locator"],
        )
        assert rec_out.bundle_outcome == "verified"
