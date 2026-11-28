from __future__ import annotations

from collections.abc import Mapping

import pytest

from tooling.governance.safe_meta_read_transport import (
    MetaHttpResponse,
    MetaReadTransportError,
    request_meta_read,
)


class SpyTransport:
    def __init__(self) -> None:
        self.call_count = 0

    def request(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, str],
        headers: Mapping[str, str],
        timeout: int,
    ) -> MetaHttpResponse:
        self.call_count += 1
        return MetaHttpResponse(status_code=200, ok=True, body_json=lambda: {})


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://attacker.invalid/v21.0/me",
        "http://graph.facebook.com/v21.0/me",
        "https://user:pass@graph.facebook.com/v21.0/me",
    ],
)
def test_meta_transport_rejects_non_allowlisted_host(bad_url: str) -> None:
    transport = SpyTransport()
    with pytest.raises(MetaReadTransportError):
        request_meta_read(transport, "synthetic-token", bad_url)
    assert transport.call_count == 0
