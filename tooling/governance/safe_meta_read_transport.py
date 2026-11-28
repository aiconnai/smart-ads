from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

ALLOWED_META_HOSTS: frozenset[str] = frozenset({"graph.facebook.com"})
_META_BASE_PREFIX = "https://graph.facebook.com"


class MetaReadTransportError(ValueError):
    """Raised when a Meta read request violates host, scheme, or read-only policy."""


class MetaApiReadError(RuntimeError):
    """Value-silent error raised when a Meta read transport call fails or returns non-OK."""


@dataclass(frozen=True)
class MetaHttpResponse:
    """Minimal HTTP response contract returned by MetaReadTransportPort."""

    status_code: int
    ok: bool
    body_json: Callable[[], object] | None = None


class MetaReadTransportPort(Protocol):
    """Dependency-injected port for executing Meta GET requests without direct network I/O."""

    def request(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, str],
        headers: Mapping[str, str],
        timeout: int,
    ) -> MetaHttpResponse: ...


def _validate_request_inputs(
    token: str,
    endpoint_or_url: str,
    method: str,
    data: object | None,
    timeout: int,
) -> None:
    """Validate read-only constraints and input types before URL resolution or I/O."""
    if not isinstance(token, str) or not token.strip():
        raise MetaReadTransportError("Meta bearer token must be a non-empty string")
    if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
        raise MetaReadTransportError("timeout must be a positive integer")
    if not isinstance(method, str) or method.strip().upper() != "GET" or data is not None:
        raise MetaReadTransportError("read-only Meta transport denies mutating request")
    if not isinstance(endpoint_or_url, str) or not endpoint_or_url.strip():
        raise MetaReadTransportError("endpoint_or_url must be a non-empty string")


def _resolve_and_sanitize_url(endpoint_or_url: str) -> str:
    """Resolve relative endpoints, enforce allowlisted HTTPS host, and strip access_token."""
    before_query = endpoint_or_url.split("?", 1)[0].split("#", 1)[0]
    if "://" in before_query or before_query.startswith("//") or ":" in before_query:
        candidate = endpoint_or_url
    else:
        stripped = endpoint_or_url.lstrip("/")
        if stripped.startswith("v21.0/"):
            candidate = f"{_META_BASE_PREFIX}/{stripped}"
        else:
            candidate = f"{_META_BASE_PREFIX}/v21.0/{stripped}"

    parts = urlsplit(candidate)
    try:
        port = parts.port
    except ValueError as exc:
        raise MetaReadTransportError("URL must target allowlisted Meta host") from exc

    host = (parts.hostname or "").lower()
    if (
        parts.scheme.lower() != "https"
        or parts.username is not None
        or parts.password is not None
        or parts.fragment != ""
        or port not in (None, 443)
        or host not in ALLOWED_META_HOSTS
    ):
        raise MetaReadTransportError("URL must target allowlisted Meta host")

    query_items = [
        (key, value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
        if key.lower() != "access_token"
    ]
    return urlunsplit(("https", host, parts.path, urlencode(query_items), ""))


def _sanitize_params(params: Mapping[str, object] | None) -> dict[str, str]:
    """Copy query parameters as strings while stripping access_token keys."""
    if params is None:
        return {}
    cleaned: dict[str, str] = {}
    for key, value in params.items():
        key_str = str(key)
        if key_str.lower() == "access_token" or value is None:
            continue
        cleaned[key_str] = str(value)
    return cleaned


def request_meta_read(
    transport: MetaReadTransportPort,
    token: str,
    endpoint_or_url: str,
    params: Mapping[str, object] | None = None,
    *,
    method: str = "GET",
    data: object | None = None,
    timeout: int = 30,
) -> object:
    """Execute a strictly read-only Meta Graph API GET request via an injected port."""
    _validate_request_inputs(token, endpoint_or_url, method, data, timeout)
    sanitized_url = _resolve_and_sanitize_url(endpoint_or_url)
    sanitized_params = _sanitize_params(params)

    try:
        response = transport.request(
            "GET",
            sanitized_url,
            params=sanitized_params,
            headers={"Authorization": f"Bearer {token}"},
            timeout=timeout,
        )
    except Exception:
        raise MetaApiReadError("Meta read request failed") from None

    if not getattr(response, "ok", False) or getattr(response, "status_code", 500) >= 400:
        raise MetaApiReadError("Meta read request failed") from None

    body_json = getattr(response, "body_json", None)
    if body_json is None:
        return {}
    try:
        return body_json()
    except Exception:
        raise MetaApiReadError("Meta read request failed") from None
