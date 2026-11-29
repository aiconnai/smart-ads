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
        self.calls: list[dict[str, object]] = []

    def request(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, str],
        headers: Mapping[str, str],
        timeout: int,
    ) -> MetaHttpResponse:
        self.calls.append(
            {
                "method": method,
                "url": url,
                "params": dict(params),
                "headers": dict(headers),
                "timeout": timeout,
            }
        )
        return MetaHttpResponse(status_code=200, ok=True, body_json=lambda: {"data": []})


def test_meta_clients_use_shared_safe_transport() -> None:
    transport = FakeReadTransport()
    token = "synthetic-client-token"

    result = request_meta_read(
        transport,
        token,
        "act_123/ads?ACCESS_TOKEN=leak&fields=name",
        params={"ACCESS_TOKEN": "leak-param", "effective_status": "ACTIVE"},
    )
    assert result == {"data": []}
    assert len(transport.calls) == 1
    recorded = transport.calls[0]
    assert recorded["method"] == "GET"
    assert str(recorded["url"]).startswith("https://graph.facebook.com/v21.0/act_123/ads")
    assert "access_token" not in str(recorded["url"]).lower()
    assert recorded["params"] == {"effective_status": "ACTIVE"}
    assert recorded["headers"] == {"Authorization": f"Bearer {token}"}

    mutating_transport = FakeReadTransport()
    with pytest.raises(MetaReadTransportError):
        request_meta_read(
            mutating_transport,
            token,
            "https://graph.facebook.com/v21.0/act_123/ads",
            method="POST",
            data={"status": "PAUSED"},
        )
    with pytest.raises(MetaReadTransportError):
        request_meta_read(
            mutating_transport,
            token,
            "https://graph.facebook.com/v21.0/act_123/ads",
            data={"status": "PAUSED"},
        )
    assert len(mutating_transport.calls) == 0
