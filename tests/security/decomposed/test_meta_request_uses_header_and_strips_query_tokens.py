from __future__ import annotations

from collections.abc import Mapping

import pytest

from tooling.governance.safe_meta_read_transport import (
    MetaHttpResponse,
    MetaReadTransportError,
    request_meta_read,
)


class FakeReadTransport:
    def __init__(self) -> None:
        self.call_count = 0
        self.captured: dict[str, object] = {}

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
        self.captured = {
            "method": method,
            "url": url,
            "params": dict(params),
            "headers": dict(headers),
            "timeout": timeout,
        }
        return MetaHttpResponse(status_code=200, ok=True, body_json=lambda: {"id": "123"})


def test_meta_request_uses_header_and_strips_query_tokens() -> None:
    transport = FakeReadTransport()
    token = "synthetic-bearer-token"
    payload = request_meta_read(
        transport,
        token,
        "https://graph.facebook.com/v21.0/me?access_token=legacy&fields=id",
        params={"access_token": "legacy-param", "limit": 1},
    )

    assert payload == {"id": "123"}
    assert transport.call_count == 1
    assert "access_token" not in str(transport.captured["url"])
    assert "fields=id" in str(transport.captured["url"])
    assert "access_token" not in transport.captured["params"]  # type: ignore[operator]
    assert transport.captured["params"] == {"limit": "1"}
    assert transport.captured["headers"] == {"Authorization": f"Bearer {token}"}

    with pytest.raises(MetaReadTransportError):
        request_meta_read(
            transport,
            token,
            "https://graph.facebook.com/v21.0/me",
            method="POST",
        )
    assert transport.call_count == 1
