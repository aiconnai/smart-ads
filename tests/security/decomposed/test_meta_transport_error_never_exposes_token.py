from __future__ import annotations

from collections.abc import Mapping

import pytest

from tooling.governance.safe_meta_read_transport import (
    MetaApiReadError,
    MetaHttpResponse,
    request_meta_read,
)


class RaisingTransport:
    def __init__(self, token: str) -> None:
        self._token = token

    def request(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, str],
        headers: Mapping[str, str],
        timeout: int,
    ) -> MetaHttpResponse:
        raise OSError(f"failed URL https://example.invalid/?access_token={self._token}")


def test_meta_transport_error_never_exposes_token() -> None:
    token = "synthetic-secret-token-value"
    transport = RaisingTransport(token)

    with pytest.raises(MetaApiReadError) as exc_info:
        request_meta_read(
            transport,
            token,
            "https://graph.facebook.com/v21.0/me",
        )

    assert token not in str(exc_info.value)
    assert exc_info.value.__cause__ is None
    assert exc_info.value.__suppress_context__ is True
