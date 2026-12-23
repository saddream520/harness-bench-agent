"""Jina Reader backed search provider (Bing/DDG)."""
from __future__ import annotations

from urllib.parse import quote_plus

from .base import (
    ErrorCode,
    ProviderError,
    SearchProvider,
    SearchResult,
    make_search_results,
)
from .base import WebError as BaseWebError


def jina_error_code(message: str) -> ErrorCode:
    lowered = message.lower()
    if "熔断" in message or "circuit" in lowered:
        return ErrorCode.CIRCUIT_OPEN
    if "超时" in message or "timed out" in lowered:
        return ErrorCode.TIMEOUT
    if "http 5" in lowered:
        return ErrorCode.HTTP_ERROR
    if "http 429" in lowered:
        return ErrorCode.RATE_LIMITED
    if "http 4" in lowered:
        return ErrorCode.HTTP_ERROR
    if "空内容" in message or "non-json" in lowered:
        return ErrorCode.PARSE_FAILED
    return ErrorCode.NETWORK


class JinaSearchProvider(SearchProvider):
    def __init__(self, client, engine: str) -> None:
        super().__init__(client)
        self.name = engine

    def available(self) -> bool:
        return self.client.jina_available(self.name)

    def unavailable_reason(self) -> str:
        return "熔断中，跳过"

    def unavailable_code(self) -> ErrorCode:
        return ErrorCode.CIRCUIT_OPEN

    def search(self, query: str, max_results: int) -> list[SearchResult]:
        from ..webtools import parse_jina_markdown, query_matches_text

        engine = self.name
        if engine == "jina-bing":
            target = (
                "https://www.bing.com/search?q="
                + quote_plus(query)
                + "&count=10"
            )
        else:
            target = "https://html.duckduckgo.com/html/?q=" + quote_plus(query)
        try:
            content, final = self.client._jina_get(
                target,
                timeout=self.client.search_timeout + 4,
                scope=f"search:{engine}",
            )
        except BaseWebError as exc:
            message = str(exc)
            code = jina_error_code(message)
            raise ProviderError(
                message,
                provider=engine,
                code=code,
                retryable=code not in {ErrorCode.CIRCUIT_OPEN},
            ) from exc
        rows = parse_jina_markdown(content, final or target)
        if not rows:
            raise ProviderError(
                "Jina 搜索无结果",
                provider=engine,
                code=ErrorCode.NO_RESULTS,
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
                "Jina 搜索结果与查询不相关",
                provider=engine,
                code=ErrorCode.IRRELEVANT,
            )
        return make_search_results(relevant[:max_results], engine)
