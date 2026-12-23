"""Jina Reader fetch provider."""
from __future__ import annotations

import time

from .base import (
    ErrorCode,
    FetchProvider,
    FetchResult,
    ProviderError,
    WebError,
    elapsed_ms,
)
from .jina_search import jina_error_code


class JinaFetchProvider(FetchProvider):
    name = "jina-reader"

    def fetch(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        as_of: str | None = None,
    ) -> FetchResult:
        from ..webtools import _jina_metadata

        client = self.client
        started = time.monotonic()
        try:
            content, final = client._jina_get(
                url,
                timeout=client.fetch_timeout + 4,
                scope=client._jina_fetch_scope(url),
            )
        except WebError as exc:
            message = str(exc)
            code = jina_error_code(message)
            raise ProviderError(
                message,
                provider=self.name,
                code=code,
                retryable=code
                not in {ErrorCode.CIRCUIT_OPEN, ErrorCode.TIMEOUT},
            ) from exc
        title, published_at = _jina_metadata(content)
        return FetchResult(
            final_url=final or url,
            status=200,
            content=content,
            content_type="text/markdown",
            provider=self.name,
            latency_ms=elapsed_ms(started),
            title=title,
            published_at=published_at,
        )

