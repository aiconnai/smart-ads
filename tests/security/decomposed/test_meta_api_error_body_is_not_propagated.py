from __future__ import annotations

from collections.abc import Mapping

import pytest

from tooling.governance.safe_meta_read_transport import (
    MetaApiReadError,
    MetaHttpResponse,
    request_meta_read,
)


class ErrorResponseTransport:
    def request(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, str],
        headers: Mapping[str, str],
        timeout: int,
    ) -> MetaHttpResponse:
        sentinel = "SENSITIVE_PROVIDER_BODY_SENTINEL"
        return MetaHttpResponse(
            status_code=400,
            ok=False,
            body_json=lambda: {"error": sentinel},
        )


def test_meta_api_error_body_is_not_propagated() -> None:
    transport = ErrorResponseTransport()
    with pytest.raises(MetaApiReadError) as exc_info:
        request_meta_read(
            transport,
            "synthetic-token",
            "https://graph.facebook.com/v21.0/me",
        )
    assert "SENSITIVE_PROVIDER_BODY_SENTINEL" not in str(exc_info.value)
