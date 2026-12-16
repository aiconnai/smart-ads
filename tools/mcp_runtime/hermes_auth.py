"""Authenticate Hermes requests against host-owned delegation before I/O (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Callable, Mapping
import hashlib
import hmac
import re

from smart_ads.contracts.scalars import ClosedValidationError, validate_opaque_ref, validate_sha256_prefixed
from smart_ads.transports.mcp.delegation import McpDelegationContext, McpRuntimeContext

_BEARER_TOKEN = re.compile(r"[A-Za-z0-9._~+/-]+=*")
_HEADER_NAMES = frozenset({
    "authorization", "x-hermes-tenant-ref", "x-hermes-cell-ref", "x-hermes-delegation-digest",
})
_FORBIDDEN = "Hermes authentication failed"


def _valid_token(token: object) -> bool:
    return type(token) is str and 0 < len(token) <= 4096 and _BEARER_TOKEN.fullmatch(token) is not None


def _read_auth_headers(headers: Mapping[str, str]) -> dict[str, str]:
    values: dict[str, str] = {}
    for name, value in headers.items():
        if type(name) is not str:
            raise ClosedValidationError(_FORBIDDEN)
        key = name.lower()
        if key not in _HEADER_NAMES and not key.startswith("x-hermes-"):
            continue
        if key not in _HEADER_NAMES or key in values or type(value) is not str:
            raise ClosedValidationError(_FORBIDDEN)
        values[key] = value
    if values.keys() != _HEADER_NAMES:
        raise ClosedValidationError(_FORBIDDEN)
    return values


class HermesContextResolver:
    """Authenticate one bearer principal and resolve its delegation on each request.

    The host scopes the in-memory lookup to this bearer principal. Given a
    tenant ref, cell ref, and delegation digest, it returns only a preverified
    delegation authorized for that request, or None. The host also supplies
    the current authenticated clock interval and uses the MCP service's cell.
    """

    def __init__(
        self,
        *,
        expected_token: str,
        cell_ref: str,
        delegation_lookup: Callable[[str, str, str], McpDelegationContext | None],
        clock_interval: Callable[[], tuple[str, str]],
    ) -> None:
        if not _valid_token(expected_token) or len(expected_token) < 32:
            raise ClosedValidationError("Invalid Hermes resolver configuration")
        if not callable(delegation_lookup) or not callable(clock_interval):
            raise ClosedValidationError("Invalid Hermes resolver configuration")
        try:
            checked_cell = validate_opaque_ref(cell_ref, field_name="cell_ref", expected_prefix="cell")
        except ClosedValidationError:
            raise ClosedValidationError("Invalid Hermes resolver configuration") from None
        self._token_digest = hashlib.sha256(expected_token.encode("ascii")).digest()
        self._cell_ref = checked_cell
        self._delegation_lookup = delegation_lookup
        self._clock_interval = clock_interval

    def resolve(self, headers: Mapping[str, str]) -> McpRuntimeContext:
        """Return a fresh runtime context after authenticating and validating the headers."""
        values = _read_auth_headers(headers)
        scheme, _, token = values["authorization"].partition(" ")
        if scheme.lower() != "bearer" or not _valid_token(token):
            raise ClosedValidationError(_FORBIDDEN)
        if not hmac.compare_digest(hashlib.sha256(token.encode("ascii")).digest(), self._token_digest):
            raise ClosedValidationError(_FORBIDDEN)
        if values["x-hermes-cell-ref"] != self._cell_ref:
            raise ClosedValidationError(_FORBIDDEN)
        try:
            tenant_ref = validate_opaque_ref(
                values["x-hermes-tenant-ref"], field_name="tenant_ref", expected_prefix="tenant",
            )
            digest = validate_sha256_prefixed(values["x-hermes-delegation-digest"], field_name="delegation_digest")
            delegation = self._delegation_lookup(tenant_ref, self._cell_ref, digest)
            if type(delegation) is not McpDelegationContext:
                raise ClosedValidationError(_FORBIDDEN)
            issued_us, valid_until_us = delegation.validate()
            if delegation.tenant_ref != tenant_ref or delegation.locator.content_digest != digest:
                raise ClosedValidationError(_FORBIDDEN)
            interval = self._clock_interval()
            if type(interval) is not tuple or len(interval) != 2:
                raise ClosedValidationError(_FORBIDDEN)
            ctx = McpRuntimeContext(interval[0], interval[1], delegation)
            lower_us, upper_us = ctx.validate_clock_bounds()
        except Exception:
            raise ClosedValidationError(_FORBIDDEN) from None
        if not issued_us <= lower_us <= upper_us < valid_until_us:
            raise ClosedValidationError(_FORBIDDEN)
        return ctx
