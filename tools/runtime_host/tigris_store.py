"""NON-PRODUCTION immutable Tigris S3 storage and external anchors, effect_authorized: false."""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import base64
import hashlib
import hmac
import http.client
import math
import re
import threading
from typing import Any
from urllib.parse import quote, urlsplit
import xml.etree.ElementTree as ET

from smart_ads.contracts.jcs import (
    MAX_JCS_SAFE_INT, ArtifactLocator, canonicalize_jcs, loads_strict_json,
)
from smart_ads.contracts.scalars import ClosedValidationError, parse_timestamp_utc_micros
from tools.runtime_ops.external_anchor import (
    ExternalAnchorError, ExternalAnchorPort, ExternalAnchorRecord,
    ExternalAnchorVerifierPort, InMemoryExternalAnchorStore,
)

_REF = re.compile(r"cell-object:sha256:([0-9a-f]{64})")
_BUCKET = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")
_KEY = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_./-]{0,1023}")
_ENDPOINT_HOST = re.compile(r"[a-zA-Z0-9.:-]+")
_XML_NS = "{http://s3.amazonaws.com/doc/2006-03-01/}"
_ANCHOR_SCHEMA = "smart_ads/runtime_ops/external_anchor/v1"
_LIST_LIMIT = 2 * 1024 * 1024


class TigrisError(ClosedValidationError):
    """Redacted storage policy, integrity or transport failure."""


@dataclass(frozen=True, slots=True, repr=False)
class S3Credentials:
    access_key_id: str
    secret_access_key: str
    session_token: str | None = None

    def __post_init__(self) -> None:
        if (
            type(self.access_key_id) is not str
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,256}", self.access_key_id)
            or type(self.secret_access_key) is not str
            or not re.fullmatch(r"[!-~]{1,1024}", self.secret_access_key)
            or (self.session_token is not None and (
                type(self.session_token) is not str
                or not re.fullmatch(r"[!-~]{1,8192}", self.session_token)
            ))
        ):
            raise TigrisError("tigris: invalid credentials")


@dataclass(frozen=True, slots=True)
class ObjectLock:
    mode: str
    retention_days: int

    def __post_init__(self) -> None:
        if (
            type(self.mode) is not str or self.mode not in {"GOVERNANCE", "COMPLIANCE"}
            or type(self.retention_days) is not int or self.retention_days <= 0
        ):
            raise TigrisError("tigris: invalid object lock configuration")


@dataclass(frozen=True, slots=True)
class TigrisConfig:
    bucket: str = field(repr=False)
    credentials: S3Credentials = field(repr=False)
    endpoint: str = field(default="https://t3.storage.dev", repr=False)
    region: str = "auto"
    allow_insecure_loopback_for_tests: bool = False
    max_object_bytes: int = 64 * 1024 * 1024
    timeout_seconds: float = 10.0
    object_lock: ObjectLock | None = None
    read_only: bool = False
    addressing_style: str = "virtual"


def _endpoint(config: TigrisConfig) -> tuple[str, str, int | None]:
    try:
        if type(config.endpoint) is not str or any(ord(c) < 33 for c in config.endpoint):
            raise ValueError
        if "?" in config.endpoint or "#" in config.endpoint or "@" in config.endpoint:
            raise ValueError
        endpoint = urlsplit(config.endpoint)
        host = endpoint.hostname
        port = endpoint.port
        if not host or not _ENDPOINT_HOST.fullmatch(host) or endpoint.path not in {"", "/"}:
            raise ValueError
        if endpoint.scheme == "https" or (
            endpoint.scheme == "http" and config.allow_insecure_loopback_for_tests is True
            and host in {"127.0.0.1", "localhost", "::1"}
        ):
            return endpoint.scheme, host, port
    except (TypeError, ValueError):
        pass
    raise TigrisError("tigris: invalid storage endpoint")


def _valid_key(key: str) -> bool:
    return bool(_KEY.fullmatch(key)) and all(
        part not in {"", ".", ".."} for part in key.split("/")
    )


def _hmac(secret: bytes, data: str) -> bytes:
    return hmac.digest(secret, data.encode("utf-8"), "sha256")


def _query_string(query: Mapping[str, str]) -> str:
    return "&".join(
        f"{key}={value}"
        for key, value in sorted((quote(k, safe=""), quote(v, safe="")) for k, v in query.items())
    )


class TigrisS3CellObjectStore:
    """S3 client implementing the enumerable cell object store port."""

    def __init__(
        self, config: TigrisConfig, *, utc_now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        if (
            not isinstance(config, TigrisConfig)
            or type(config.bucket) is not str or not _BUCKET.fullmatch(config.bucket) or ".." in config.bucket
            or not isinstance(config.credentials, S3Credentials)
            or type(config.region) is not str or not re.fullmatch(r"[a-z0-9-]{1,64}", config.region)
            or type(config.max_object_bytes) is not int or not 1 <= config.max_object_bytes <= 268_435_456
            or type(config.timeout_seconds) not in {int, float} or not 0 < config.timeout_seconds <= 120
            or not math.isfinite(config.timeout_seconds)
            or type(config.allow_insecure_loopback_for_tests) is not bool
            or (config.object_lock is not None and not isinstance(config.object_lock, ObjectLock))
            or type(config.read_only) is not bool
            or type(config.addressing_style) is not str or config.addressing_style not in {"path", "virtual"}
            or not callable(utc_now)
        ):
            raise TigrisError("tigris: invalid storage configuration")
        self._scheme, self._host, self._port = _endpoint(config)
        if config.addressing_style == "virtual":
            if "." in config.bucket or ":" in self._host or self._scheme != "https":
                raise TigrisError("tigris: invalid virtual-hosted bucket or endpoint")
            self._host = f"{config.bucket}.{self._host}"
        self._config = config
        self._utc_now = utc_now

    @property
    def max_object_bytes(self) -> int:
        return self._config.max_object_bytes

    def independent_destination(self, other: TigrisS3CellObjectStore) -> bool:
        """Check that the configured bucket and credential pair differ."""
        own, peer = self._config, other._config
        return (
            own.bucket != peer.bucket
            and own.credentials.access_key_id != peer.credentials.access_key_id
            and not hmac.compare_digest(own.credentials.secret_access_key, peer.credentials.secret_access_key)
        )

    def _signed_headers(
        self, method: str, path: str, query: str, raw: bytes, headers: Mapping[str, str], now: datetime,
    ) -> dict[str, str]:
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        day = stamp[:8]
        host = f"[{self._host}]" if ":" in self._host else self._host
        if self._port is not None:
            host = f"{host}:{self._port}"
        payload_hash = hashlib.sha256(raw).hexdigest()
        signed = {
            **headers, "host": host, "x-amz-content-sha256": payload_hash, "x-amz-date": stamp,
        }
        creds = self._config.credentials
        if creds.session_token is not None:
            signed["x-amz-security-token"] = creds.session_token
        names = ";".join(sorted(signed))
        fields = "".join(f"{name}:{signed[name]}\n" for name in sorted(signed))
        canonical_request = "\n".join((method, path, query, fields, names, payload_hash))
        region = self._config.region
        scope = f"{day}/{region}/s3/aws4_request"
        request_digest = hashlib.sha256(canonical_request.encode()).hexdigest()
        to_sign = f"AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{request_digest}"
        signing_key = ("AWS4" + creds.secret_access_key).encode()
        for component in (day, region, "s3", "aws4_request"):
            signing_key = _hmac(signing_key, component)
        signature = _hmac(signing_key, to_sign).hex()
        signed["authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={creds.access_key_id}/{scope}, "
            f"SignedHeaders={names}, Signature={signature}"
        )
        return signed

    def _request(
        self, method: str, key: str, *, allowed: frozenset[int], response_limit: int = 0,
        query: Mapping[str, str] | None = None, body: bytes | None = None,
        headers: Mapping[str, str] | None = None, minimum_retention: datetime | None = None,
        put_time: datetime | None = None,
    ) -> tuple[int, bytes]:
        if (
            method not in {"GET", "HEAD", "PUT"} or (key and not _valid_key(key))
            or (not key and (method != "GET" or not query))
            or (method == "PUT" and (
                self._config.read_only or headers is None or headers.get("if-none-match") != "*" or query
            ))
        ):
            raise TigrisError("tigris: storage operation refused")
        client: http.client.HTTPConnection | None = None
        try:
            path = "/" + quote(key, safe="/")
            if self._config.addressing_style == "path":
                path = f"/{self._config.bucket}" + (path if key else "")
            encoded = _query_string(query or {})
            target = path + ("?" + encoded if encoded else "")
            signed = self._signed_headers(method, path, encoded, body or b"", headers or {}, put_time or self._now())
            connection_type = http.client.HTTPSConnection if self._scheme == "https" else http.client.HTTPConnection
            client = connection_type(self._host, self._port, timeout=self._config.timeout_seconds)
            client.set_debuglevel(0)
            client.request(method, target, body=body, headers=signed)
            with client.getresponse() as response:
                if response.status in allowed:
                    if response.status == 200 and method == "GET" and minimum_retention is not None:
                        self._verify_retention(response, minimum_retention)
                    if response.status != 200 or method != "GET":
                        return response.status, b""
                    return response.status, _read_bounded(response, response_limit)
        except Exception:
            pass
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass
        raise TigrisError("tigris: storage request failed")

    def _now(self) -> datetime:
        now = self._utc_now()
        if not isinstance(now, datetime) or now.utcoffset() is None:
            raise ValueError
        return now.astimezone(timezone.utc)

    def _verify_retention(self, response: http.client.HTTPResponse, minimum: datetime) -> None:
        lock = self._config.object_lock
        mode = response.getheader("x-amz-object-lock-mode")
        expires = response.getheader("x-amz-object-lock-retain-until-date", "")
        expires_at = datetime.fromisoformat(expires)
        if (
            lock is None or mode not in (lock.mode, "COMPLIANCE")
            or expires_at.utcoffset() != timedelta(0) or expires_at < minimum or expires_at <= self._now()
        ):
            raise ValueError

    def _get(self, key: str, *, minimum_retention: datetime | None = None) -> bytes | None:
        status, raw = self._request(
            "GET", key, allowed=frozenset({200, 404}), response_limit=self.max_object_bytes,
            minimum_retention=minimum_retention,
        )
        return raw if status == 200 else None

    def _append(self, key: str, raw: bytes) -> None:
        if self._config.read_only or type(raw) is not bytes or len(raw) > self.max_object_bytes or not _valid_key(key):
            raise TigrisError("tigris: append refused")
        headers = {"content-type": "application/octet-stream", "if-none-match": "*"}
        lock = self._config.object_lock
        now = expires = None
        if lock is not None:
            try:
                now = self._now()
                # Round up to the next supported whole second to preserve the full duration.
                expires = now + timedelta(days=lock.retention_days)
                if expires.microsecond:
                    expires = expires.replace(microsecond=0) + timedelta(seconds=1)
            except Exception:
                raise TigrisError("tigris: invalid retention deadline") from None
            headers.update({
                "x-amz-object-lock-mode": lock.mode,
                "x-amz-object-lock-retain-until-date": expires.isoformat(timespec="seconds").replace("+00:00", "Z"),
                "x-amz-checksum-sha256": base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii"),
            })
        status, _ = self._request(
            "PUT", key, allowed=frozenset({200, 201, 204, 409, 412}), body=raw, headers=headers, put_time=now,
        )
        if status == 409:
            raise TigrisError("tigris: concurrent append must be retried")
        # A conditional retry preserves the earlier object's existing, still-active retention.
        readback = self._get(key, minimum_retention=now if status == 412 else expires)
        if readback is None or not hmac.compare_digest(readback, raw):
            raise TigrisError("tigris: immutable readback mismatch")

    def _list_keys(self, prefix: str, *, start_after: str | None = None) -> Iterator[str]:
        query = {"list-type": "2", "prefix": prefix}
        if start_after is not None:
            query["start-after"] = start_after
        seen: set[str] = set()
        previous = start_after
        while True:
            _, raw = self._request("GET", "", allowed=frozenset({200}), response_limit=_LIST_LIMIT, query=query)
            keys, token = _list_page(raw, prefix)
            for key in keys:
                if previous is not None and key <= previous:
                    raise TigrisError("tigris: listing keys out of order")
                previous = key
                yield key
            if token is None:
                return
            if token in seen or len(seen) >= 100_000:
                raise TigrisError("tigris: invalid pagination")
            seen.add(token)
            query.pop("start-after", None)
            query["continuation-token"] = token

    def put_bytes(self, raw: bytes) -> str:
        if type(raw) is not bytes or len(raw) > self.max_object_bytes:
            raise TigrisError("tigris: invalid object payload")
        digest = hashlib.sha256(raw).hexdigest()
        self._append(f"objects/sha256/{digest[:2]}/{digest}", raw)
        return f"cell-object:sha256:{digest}"

    def get_bytes(self, object_ref: str, *, expected_size_bytes: int | None = None) -> bytes:
        digest = _ref_digest(object_ref)
        if expected_size_bytes is not None and (
            type(expected_size_bytes) is not int or not 0 <= expected_size_bytes <= self.max_object_bytes
        ):
            raise TigrisError("tigris: invalid expected object size")
        raw = self._get(f"objects/sha256/{digest[:2]}/{digest}")
        if (
            raw is None or hashlib.sha256(raw).hexdigest() != digest
            or (expected_size_bytes is not None and len(raw) != expected_size_bytes)
        ):
            raise TigrisError("tigris: object unavailable or integrity mismatch")
        return raw

    def has_object(self, object_ref: str) -> bool:
        digest = _ref_digest(object_ref)
        status, _ = self._request(
            "HEAD", f"objects/sha256/{digest[:2]}/{digest}", allowed=frozenset({200, 404}),
        )
        return status == 200

    def put_json_artifact(self, schema_id: str, payload: Mapping[str, Any]) -> ArtifactLocator:
        try:
            if payload.get("$schema") != schema_id:
                raise ValueError
            raw = canonicalize_jcs(payload)
            loads_strict_json(raw)
            locator = ArtifactLocator.for_canonical_bytes(schema_id, raw)
        except Exception:
            raise TigrisError("tigris: invalid JSON artifact") from None
        self.put_bytes(raw)
        return locator

    def get_json_artifact(self, locator: ArtifactLocator) -> dict[str, Any]:
        try:
            if type(locator) is not ArtifactLocator:
                raise ValueError
            checked = ArtifactLocator.from_dict(locator.to_dict())
            raw = self.get_bytes(checked.object_ref)
            doc = loads_strict_json(raw)
            if type(doc) is dict and doc.get("$schema") == checked.artifact_type and canonicalize_jcs(doc) == raw:
                return doc
        except Exception:
            pass
        raise TigrisError("tigris: invalid or unavailable JSON artifact")

    def iter_object_refs(self) -> Iterator[str]:
        for key in self._list_keys("objects/sha256/"):
            _, _, shard, digest = key.split("/") if key.count("/") == 3 else ("", "", "", "")
            if not re.fullmatch(r"[0-9a-f]{64}", digest) or shard != digest[:2]:
                raise TigrisError("tigris: invalid object key in listing")
            yield f"cell-object:sha256:{digest}"


def _read_bounded(response: http.client.HTTPResponse, limit: int) -> bytes:
    declared = response.getheader("Content-Length")
    if declared is not None and (not declared.isascii() or not declared.isdecimal() or int(declared) > limit):
        raise ValueError
    if response.getheader("Content-Encoding", "identity").lower() != "identity":
        raise ValueError
    raw = response.read(limit + 1)
    if len(raw) > limit or (declared is not None and len(raw) != int(declared)):
        raise ValueError
    return raw


def _ref_digest(ref: str) -> str:
    match = _REF.fullmatch(ref) if type(ref) is str else None
    if match is None:
        raise TigrisError("tigris: invalid object reference")
    return match[1]


def _list_page(raw: bytes, prefix: str) -> tuple[list[str], str | None]:
    try:
        text = raw.decode("utf-8")
        if "<!" in text:
            raise ValueError
        root = ET.fromstring(text)
        ns = _XML_NS if root.tag.startswith(_XML_NS) else ""
        if root.tag != ns + "ListBucketResult":
            raise ValueError
        keys = [obj.findtext(ns + "Key", "") for obj in root.findall(ns + "Contents")]
        if any(not key.startswith(prefix) or not _valid_key(key) for key in keys):
            raise ValueError
        pagination = root.findtext(ns + "IsTruncated")
        token = root.findtext(ns + "NextContinuationToken")
        if pagination == "false" and token is None:
            return keys, None
        if pagination == "true" and token and keys and len(token) <= 8192:
            return keys, token
    except Exception:
        pass
    raise TigrisError("tigris: invalid ListObjectsV2 response")


class ReadOnlyArtifactStore:
    """Provide the governance Store.get interface on a cell object store."""

    def __init__(self, store: TigrisS3CellObjectStore) -> None:
        self._store = store

    def get(self, locator: dict[str, Any], expected_type: str | None = None) -> dict[str, Any]:
        try:
            checked = ArtifactLocator.from_dict(locator, expected_type=expected_type)
            return self._store.get_json_artifact(checked)
        except Exception:
            pass
        raise TigrisError("tigris: invalid or unavailable artifact")


class TigrisExternalAnchorStore(ExternalAnchorPort):
    """One append-only, contiguous, signed anchor sequence in a dedicated S3 prefix."""

    def __init__(
        self, store: TigrisS3CellObjectStore, *, verifier: ExternalAnchorVerifierPort,
        namespace: str = "default", minimum_anchor_seq: int | None = None,
    ) -> None:
        if (
            not isinstance(verifier, ExternalAnchorVerifierPort)
            or type(namespace) is not str or not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", namespace)
            or store._config.object_lock is None
            or (minimum_anchor_seq is not None and (
                type(minimum_anchor_seq) is not int or not 1 <= minimum_anchor_seq <= MAX_JCS_SAFE_INT
            ))
        ):
            raise ExternalAnchorError("runtime_host: invalid anchor configuration")
        self._store = store
        self._verifier = verifier
        self._prefix = f"anchors/{namespace}/"
        self._minimum_seq = minimum_anchor_seq
        self._lock = threading.Lock()
        self._tip: ExternalAnchorRecord | None = None

    def _key(self, seq: int) -> str:
        return f"{self._prefix}{seq:016d}.json"

    def _read(self, key: str) -> ExternalAnchorRecord:
        try:
            raw = self._store._get(key, minimum_retention=self._store._now())
            doc = loads_strict_json(raw) if raw is not None else None
            if type(doc) is dict and doc.pop("$schema", None) == _ANCHOR_SCHEMA:
                record = ExternalAnchorRecord(**doc)
                if (
                    self._key(record.anchor_seq) == key and record.canonical_json() == raw
                    and self._verifier.verify_anchor(record) is True
                ):
                    return record
        except Exception:
            pass
        raise ExternalAnchorError("runtime_host: invalid stored anchor")

    def _verify(
        self, anchor: ExternalAnchorRecord, previous: ExternalAnchorRecord | None, *, adjacent: bool = True,
    ) -> None:
        try:
            if type(anchor) is not ExternalAnchorRecord or self._verifier.verify_anchor(anchor) is not True:
                raise ValueError
            rules = InMemoryExternalAnchorStore()
            if previous is not None:
                if anchor.anchor_id != previous.anchor_id:
                    raise ValueError
                rules.publish_anchor(previous)
                newer = parse_timestamp_utc_micros(anchor.anchored_at_utc, field_name="anchor", allow_whole_seconds=True)
                older = parse_timestamp_utc_micros(previous.anchored_at_utc, field_name="anchor", allow_whole_seconds=True)
                if newer < older:
                    raise ValueError
            if not adjacent or anchor.anchor_seq == (1 if previous is None else previous.anchor_seq + 1):
                rules.publish_anchor(anchor)
                return
        except Exception:
            pass
        raise ExternalAnchorError("runtime_host: anchor signature, continuity or monotonicity failed")

    def _latest(self) -> ExternalAnchorRecord | None:
        previous = self._tip
        start_after = self._key(previous.anchor_seq) if previous is not None else None
        seq = previous.anchor_seq if previous is not None else 0
        if start_after is not None and self._read(start_after) != previous:
            raise ExternalAnchorError("runtime_host: stored anchor changed")
        pointer_key = self._prefix + "latest.json"
        pointer_listed = False
        # The ordered key index proves that no position is missing without downloading each object.
        for key in self._store._list_keys(self._prefix, start_after=start_after):
            if key == pointer_key:
                pointer_listed = True
                continue
            seq += 1
            if key != self._key(seq):
                raise ExternalAnchorError("runtime_host: anchor index is not contiguous")
        if self._minimum_seq is not None and seq < self._minimum_seq:
            raise ExternalAnchorError("runtime_host: anchor sequence below configured minimum")

        verified = {previous.anchor_seq: previous} if previous is not None else {}

        def read(position: int) -> ExternalAnchorRecord:
            if position not in verified:
                verified[position] = self._read(self._key(position))
            return verified[position]

        # An independently maintained pointer can pin a digest, but never selects the returned tip.
        if pointer_listed:
            try:
                pointer = loads_strict_json(self._store._get(pointer_key))
                position = pointer["anchor_seq"]
                if (
                    set(pointer) != {"anchor_seq", "anchor_digest"}
                    or type(position) is not int or not 1 <= position <= seq
                    or pointer["anchor_digest"] != read(position).digest()
                ):
                    raise ValueError
            except Exception:
                raise ExternalAnchorError("runtime_host: invalid latest anchor pointer") from None
        if not seq or (previous is not None and seq == previous.anchor_seq):
            return previous
        current = read(seq)
        predecessor = read(seq - 1) if seq > 1 else None
        self._verify(current, predecessor)
        baseline = previous
        if baseline is None and self._minimum_seq is not None and self._minimum_seq < seq:
            baseline = read(self._minimum_seq)
        if baseline is not None and predecessor != baseline:
            self._verify(predecessor, baseline, adjacent=False)
        self._tip = current
        return current

    def latest_anchor(self) -> ExternalAnchorRecord | None:
        with self._lock:
            return self._latest()

    def publish_anchor(self, anchor: ExternalAnchorRecord) -> None:
        with self._lock:
            previous = self._latest()
            if previous is not None and anchor == previous:
                return
            self._verify(anchor, previous)
            self._store._append(self._key(anchor.anchor_seq), anchor.canonical_json())
            self._tip = anchor
