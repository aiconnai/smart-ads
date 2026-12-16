from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
from urllib.parse import parse_qs, unquote, urlsplit
import xml.etree.ElementTree as ET

import pytest

from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.ports.storage import EnumerableCellObjectStorePort
from tools.runtime_host.tigris_store import (
    ObjectLock, ReadOnlyArtifactStore, S3Credentials, TigrisConfig, TigrisError, TigrisExternalAnchorStore,
    TigrisS3CellObjectStore,
)
from tools.runtime_ops.external_anchor import ExternalAnchorError, ExternalAnchorPort, ExternalAnchorRecord

FIXED_TIME = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)
_TOKEN = "next +/="
_CREDS = S3Credentials("demo_access", "demo_private_signing_key", "demo_session_token")


class FakeS3:
    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.retention: dict[str, dict[str, str]] = {}
        self.apply_retention = True
        self.requests = []
        self.signature_errors: list[str] = []
        self.status_override: dict[str, int] = {}
        self.lock = threading.Lock()

    def server(self) -> ThreadingHTTPServer:
        state = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def _run(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length else b""
                with state.lock:
                    state.requests.append((self.command, self.path, dict(self.headers)))
                    try:
                        state.verify_signature(self.command, self.path, dict(self.headers), raw)
                    except Exception as exc:
                        state.signature_errors.append(type(exc).__name__)
                    status, body = state.respond(self.command, self.path, self.headers, raw)
                    retention = state.retention.get(urlsplit(self.path).path, {}).copy()
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                for name, value in retention.items():
                    self.send_header(name, value)
                if status == 307:
                    self.send_header("Location", "/leak")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            do_GET = do_HEAD = do_PUT = _run

        return ThreadingHTTPServer(("127.0.0.1", 0), Handler)

    def verify_signature(self, method: str, target: str, headers: dict[str, str], raw: bytes) -> None:
        hdr = {name.lower(): value for name, value in headers.items()}
        access, scope_fields = hdr["authorization"].removeprefix("AWS4-HMAC-SHA256 Credential=").split("/", 1)
        scope, fields, signature = scope_fields.split(", ")
        credentials = _CREDS if access == _CREDS.access_key_id else S3Credentials("backup_access", "backup_signing_key")
        assert access == credentials.access_key_id
        stamp = hdr["x-amz-date"]
        assert scope == f"{stamp[:8]}/auto/s3/aws4_request"
        assert hdr.get("x-amz-security-token") == credentials.session_token
        names = fields.removeprefix("SignedHeaders=")
        canonical_headers = "".join(f"{field}:{hdr[field]}\n" for field in names.split(";"))
        assert hdr["x-amz-content-sha256"] == hashlib.sha256(raw).hexdigest()
        path, _, query = target.partition("?")
        canonical = "\n".join((method, path, query, canonical_headers, names, hdr["x-amz-content-sha256"]))
        digest = hashlib.sha256(canonical.encode()).hexdigest()
        key = ("AWS4" + credentials.secret_access_key).encode()
        for part in scope.split("/"):
            key = hmac.new(key, part.encode(), hashlib.sha256).digest()
        msg = f"AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{digest}".encode()
        assert signature == "Signature=" + hmac.new(key, msg, hashlib.sha256).hexdigest()

    def respond(self, method, target, headers, raw):
        if method in self.status_override:
            return self.status_override[method], b"provider message demo_session_token demo_private_signing_key"
        parsed = urlsplit(target)
        if parsed.query:
            bucket = parsed.path + "/"
            params = parse_qs(parsed.query)
            assert params["list-type"] == ["2"]
            prefix = params["prefix"][0]
            keys = sorted(
                key.removeprefix(bucket) for key in self.objects
                if key.startswith(bucket + prefix) and key.removeprefix(bucket) > params.get("start-after", [""])[0]
            )
            if "continuation-token" in params:
                assert params["continuation-token"] == [_TOKEN]
                root = listing(keys[1:], None)
            else:
                root = listing(keys[:1], _TOKEN) if len(keys) > 1 and "start-after" not in params else listing(keys, None)
            return 200, root
        key = unquote(parsed.path)
        if method == "PUT":
            assert headers.get("If-None-Match") == "*"
            if key in self.objects:
                return 412, b""
            self.objects[key] = raw
            if self.apply_retention and headers.get("x-amz-object-lock-mode"):
                self.retention[key] = {
                    name: headers[name] for name in ("x-amz-object-lock-mode", "x-amz-object-lock-retain-until-date")
                }
            return 200, b""
        if key in self.objects:
            return 200, self.objects[key]
        return 404, b""


def listing(keys: list[str], token: str | None) -> bytes:
    root = ET.Element("ListBucketResult", xmlns="http://s3.amazonaws.com/doc/2006-03-01/")
    ET.SubElement(root, "IsTruncated").text = "true" if token else "false"
    for key in keys:
        ET.SubElement(ET.SubElement(root, "Contents"), "Key").text = key
    if token:
        ET.SubElement(root, "NextContinuationToken").text = token
    return ET.tostring(root)


@pytest.fixture
def tigris(http_loopback):
    mock = FakeS3()
    with http_loopback(mock.server) as port:
        config = TigrisConfig(
            "test-bucket", _CREDS, endpoint=f"http://127.0.0.1:{port}", allow_insecure_loopback_for_tests=True,
            addressing_style="path", object_lock=ObjectLock("COMPLIANCE", 365),
        )
        yield mock, config, lambda cfg=config: TigrisS3CellObjectStore(cfg, utc_now=lambda: FIXED_TIME)
    assert not mock.signature_errors


def test_sigv4_conditional_write_json_head_and_pagination(tigris) -> None:
    mock, config, build = tigris
    store = build()
    assert isinstance(store, EnumerableCellObjectStorePort)
    first = store.put_bytes(b"hello")
    assert store.put_bytes(b"hello") == first
    assert store.get_bytes(first, expected_size_bytes=5) == b"hello"
    assert store.has_object(first)
    assert not store.has_object("cell-object:sha256:" + "0" * 64)
    schema = "smart_ads/example/v1"
    payload = {"$schema": schema, "name": "fixture"}
    locator = store.put_json_artifact(schema, payload)
    assert ReadOnlyArtifactStore(store).get(locator.to_dict(), schema) == payload
    assert set(store.iter_object_refs()) == {first, locator.object_ref}
    assert any("continuation-token=next%20%2B%2F%3D" in path for _, path, _ in mock.requests)
    for method, _, headers in mock.requests:
        if method == "PUT":
            hdr = {k.lower(): v for k, v in headers.items()}
            assert hdr["x-amz-object-lock-mode"] == "COMPLIANCE"
            assert hdr["x-amz-object-lock-retain-until-date"] == "2027-12-15T12:00:00Z"
            assert "x-amz-checksum-sha256" in hdr


def test_tigris_fails_closed_on_conflict_tamper_size_invalid_locator_and_redirect(tigris) -> None:
    mock, config, build = tigris
    store = build(replace(config, max_object_bytes=32))
    reference = store.put_bytes(b"fixture")
    key = next(iter(mock.objects))
    for invalid in [reference + "/../secret", reference.upper(), "token=demo-session"]:
        with pytest.raises(TigrisError, match="invalid object reference"):
            store.has_object(invalid)
    with pytest.raises(TigrisError, match="invalid object payload"):
        store.put_bytes(b"x" * 33)
    with pytest.raises(TigrisError, match="integrity mismatch"):
        store.get_bytes(reference, expected_size_bytes=6)
    with pytest.raises(TigrisError):
        store.get_json_artifact(ArtifactLocator.from_digest("smart_ads/incorrect/v1", reference.removeprefix("cell-object:")))
    mock.objects[key] = b"tampered"
    with pytest.raises(TigrisError, match="readback mismatch"):
        store.put_bytes(b"fixture")
    with pytest.raises(TigrisError, match="integrity mismatch"):
        store.get_bytes(reference)
    mock.objects[key] = b"x" * 33
    with pytest.raises(TigrisError, match="storage request failed"):
        store.get_bytes(reference)
    mock.status_override["GET"] = 307
    with pytest.raises(TigrisError) as exc:
        store.get_bytes(reference)
    assert str(exc.value) == "tigris: storage request failed"
    assert exc.value.__context__ is None
    assert not any(path == "/leak" for _, path, _ in mock.requests)


@pytest.mark.parametrize("endpoint", [
    "http://remote.example", "https://user:demo-password@remote.example", "https://remote.example?token=demo",
    "https://remote.example/namespace", "https://remote.example/#secret",
])
def test_tigris_rejects_unsafe_endpoints(endpoint: str) -> None:
    with pytest.raises(TigrisError, match="invalid storage endpoint"):
        TigrisS3CellObjectStore(TigrisConfig("test-bucket", _CREDS, endpoint=endpoint, allow_insecure_loopback_for_tests=True))
    assert "demo_private_signing_key" not in repr(_CREDS)


@pytest.mark.parametrize("duration", [0, -1, True, 1.5, "365", None])
def test_invalid_retention_duration_is_refused(duration) -> None:
    with pytest.raises(TigrisError, match="invalid object lock configuration"):
        ObjectLock("COMPLIANCE", duration)


def test_retention_advances_for_each_put_and_readback_requires_active_lock(tigris) -> None:
    mock, config, _ = tigris
    now = FIXED_TIME
    store = TigrisS3CellObjectStore(config, utc_now=lambda: now)
    first = store.put_bytes(b"first")
    now += timedelta(days=40, microseconds=1)
    store.put_bytes(b"second")
    assert [hdr["x-amz-object-lock-retain-until-date"] for hdr in mock.retention.values()] == [
        "2027-12-15T12:00:00Z", "2028-01-24T12:00:01Z",
    ]
    assert store.put_bytes(b"first") == first
    now += timedelta(days=365)
    with pytest.raises(TigrisError):
        store.put_bytes(b"first")
    mock.apply_retention = False
    with pytest.raises(TigrisError):
        store.put_bytes(b"storage ignored lock")


def test_virtual_host_signs_bucket_hostname_without_bucket_path(monkeypatch) -> None:
    from tools.runtime_host import tigris_store

    mock = FakeS3()

    class TLSConnection:
        def __init__(self, host, port, *, timeout):
            assert (host, port, timeout) == ("test-bucket.t3.storage.dev", None, 10)

        def set_debuglevel(self, level):
            assert level == 0

        def request(self, method, target, *, body, headers):
            assert target.startswith("/objects/sha256/") and headers["host"] == "test-bucket.t3.storage.dev"
            mock.verify_signature(method, target, headers, b"")

        def getresponse(self):
            from contextlib import nullcontext
            from types import SimpleNamespace

            return nullcontext(SimpleNamespace(status=404))

        def close(self):
            pass

    monkeypatch.setattr(tigris_store.http.client, "HTTPSConnection", TLSConnection)
    store = TigrisS3CellObjectStore(TigrisConfig("test-bucket", _CREDS), utc_now=lambda: FIXED_TIME)
    assert store.has_object("cell-object:sha256:" + "a" * 64) is False


def _anchor(seq: int, epoch: int, digest_letter: str = "a", events: int = 0) -> ExternalAnchorRecord:
    return ExternalAnchorRecord(
        "test-anchor", seq, epoch, "sha256:" + digest_letter * 64, 0, None,
        events, "sha256:" + "c" * 64 if events else None, "2026-12-15T12:00:00Z", "sha256:" + "b" * 64,
    )


class AnchorVerifier:
    def verify_anchor(self, anchor: ExternalAnchorRecord) -> bool:
        return anchor.signature_digest == "sha256:" + "b" * 64


def test_anchor_store_resumes_from_s3_and_fails_closed_on_regression_and_durable_tamper(tigris) -> None:
    mock, _, build = tigris
    store = TigrisExternalAnchorStore(build(), verifier=AnchorVerifier())
    assert isinstance(store, ExternalAnchorPort)
    assert store.latest_anchor() is None
    first = _anchor(1, 1)
    store.publish_anchor(first)
    store.publish_anchor(first)
    for bad in (_anchor(3, 2), _anchor(2, 0), _anchor(2, 1, "d"), replace(_anchor(2, 2), signature_digest="sha256:" + "e" * 64)):
        with pytest.raises(ExternalAnchorError):
            store.publish_anchor(bad)
    second = _anchor(2, 3, "f", events=3)
    TigrisExternalAnchorStore(build(), verifier=AnchorVerifier()).publish_anchor(second)
    assert store.latest_anchor() == second
    assert TigrisExternalAnchorStore(build(), verifier=AnchorVerifier()).latest_anchor() == second
    pinned = TigrisExternalAnchorStore(build(), verifier=AnchorVerifier(), minimum_anchor_seq=2)
    mock.objects.pop(next(key for key in mock.objects if key.endswith("0000000000000002.json")))
    with pytest.raises(ExternalAnchorError, match="invalid stored anchor"):
        store.latest_anchor()
    with pytest.raises(ExternalAnchorError, match="below configured minimum"):
        pinned.latest_anchor()


def test_anchor_cold_reads_use_index_and_verify_pointer_tip_chain_and_lock(tigris) -> None:
    mock, config, build = tigris
    with pytest.raises(ExternalAnchorError, match="invalid anchor configuration"):
        TigrisExternalAnchorStore(build(replace(config, object_lock=None)), verifier=AnchorVerifier())
    pinned = TigrisExternalAnchorStore(build(), verifier=AnchorVerifier(), minimum_anchor_seq=1)
    with pytest.raises(ExternalAnchorError, match="below configured minimum"):
        pinned.latest_anchor()
    writer = TigrisExternalAnchorStore(build(), verifier=AnchorVerifier())
    for seq in range(1, 11):
        writer.publish_anchor(_anchor(seq, seq))
    base = "/test-bucket/anchors/default/"
    pointer = base + "latest.json"
    mock.objects[pointer] = canonicalize_jcs({"anchor_seq": 8, "anchor_digest": _anchor(8, 8).digest()})
    mock.requests.clear()
    assert pinned.latest_anchor() == _anchor(10, 10)
    reads = [path for method, path, _ in mock.requests if method == "GET" and "?" not in path]
    assert set(reads) == {pointer, *(base + f"{seq:016d}.json" for seq in (1, 8, 9, 10))}

    def cold():
        return TigrisExternalAnchorStore(build(), verifier=AnchorVerifier()).latest_anchor()

    mock.objects[pointer] = canonicalize_jcs({"anchor_seq": 8, "anchor_digest": _anchor(9, 9).digest()})
    with pytest.raises(ExternalAnchorError, match="invalid latest anchor pointer"):
        cold()
    mock.objects.pop(pointer)
    tip = base + "0000000000000010.json"
    mock.objects[tip] = _anchor(10, 8).canonical_json()
    with pytest.raises(ExternalAnchorError, match="continuity or monotonicity"):
        cold()
    mock.objects[tip] = _anchor(10, 10).canonical_json()
    mock.retention.pop(tip)
    with pytest.raises(ExternalAnchorError, match="invalid stored anchor"):
        cold()
    mock.objects.pop(base + "0000000000000006.json")
    with pytest.raises(ExternalAnchorError, match="index is not contiguous"):
        cold()


def test_concurrent_anchor_writers_cannot_fork_same_sequence(tigris) -> None:
    _, _, build = tigris
    writers = [TigrisExternalAnchorStore(build(), verifier=AnchorVerifier()) for _ in range(2)]

    def publish(index):
        try:
            writers[index].publish_anchor(_anchor(1, 1, "ad"[index]))
            return True
        except (ExternalAnchorError, TigrisError):
            return False

    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(publish, [0, 1])) == [False, True]
    assert writers[0].latest_anchor() == writers[1].latest_anchor()
