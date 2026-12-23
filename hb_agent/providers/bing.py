"""Bing HTML search provider."""
from __future__ import annotations

import requests

from .base import (
    ErrorCode,
    ProviderError,
    SearchProvider,
    SearchResult,
    http_error_code,
    make_search_results,
)


class BingDirectProvider(SearchProvider):
    name = "bing-direct"

    def search(self, query: str, max_results: int) -> list[SearchResult]:
        from ..webtools import _decode_bytes, parse_bing_html, query_matches_text

        client = self.client
        try:
            response = client._request(
                "GET",
                client.bing_search_url,
                params={"q": query, "count": max_results},
                timeout=client.search_timeout,
            )
        except requests.RequestException as exc:
            raise ProviderError(
                f"Bing 网络错误: {type(exc).__name__}",
                provider=self.name,
                code=(
                    ErrorCode.TIMEOUT
                    if isinstance(exc, requests.Timeout)
                    else ErrorCode.NETWORK
                ),
                retryable=True,
            ) from exc
        try:
            if response.status_code >= 400:
                raise ProviderError(
                    f"Bing HTTP {response.status_code}",
                    provider=self.name,
                    code=http_error_code(response.status_code),
                    status=response.status_code,
                )
            html = _decode_bytes(
                response.content,
                response.headers.get("content-type", ""),
            )
        finally:
            response.close()
        rows = parse_bing_html(html)
        if not rows:
            raise ProviderError(
                "Bing 未返回可解析结果",
                provider=self.name,
                code=ErrorCode.PARSE_FAILED,
            )
        relevant = [
            row
            for row in rows
            if query_matches_text(
                query, row.get("title", ""), row.get("snippet", "")
            )
        ]
        if not relevant:
            raise ProviderError(
                "Bing 结果与查询不相关",
                provider=self.name,
                code=ErrorCode.IRRELEVANT,
            )
        return make_search_results(relevant[:max_results], self.name)

