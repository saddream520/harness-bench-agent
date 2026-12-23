"""Toutiao search provider."""
from __future__ import annotations

import time

import requests

from .base import (
    ErrorCode,
    ProviderError,
    SearchProvider,
    SearchResult,
    http_error_code,
    make_search_results,
)


class ToutiaoProvider(SearchProvider):
    name = "toutiao"

    def search(self, query: str, max_results: int) -> list[SearchResult]:
        from ..webtools import _decode_bytes, parse_toutiao_html, query_matches_text

        client = self.client
        rows: list[dict[str, str]] = []
        errors: list[str] = []
        for attempt in range(2):
            if not client._could_try(2.0):
                errors.append("时间预算不足")
                break
            params: dict[str, object] = {
                "keyword": query,
                "pd": "information",
                "source": "search_subtab_switch",
                "from": "information",
                "aid": "1455",
            }
            if attempt:
                params["_"] = str(int(time.time() * 1000))
                params["page_num"] = "1"
            try:
                response = client._request(
                    "GET",
                    client.toutiao_search_url,
                    params=params,
                    timeout=client.search_timeout,
                )
            except requests.RequestException as exc:
                errors.append(f"今日头条网络错误: {type(exc).__name__}")
                continue
            try:
                if response.status_code >= 400:
                    errors.append(f"今日头条 HTTP {response.status_code}")
                    continue
                html = _decode_bytes(
                    response.content,
                    response.headers.get("content-type", ""),
                )
            finally:
                response.close()
            rows = parse_toutiao_html(html, client.toutiao_search_url)
            if rows:
                break
        if not rows:
            detail = "；".join(dict.fromkeys(errors)) or "未返回可解析结果"
            raise ProviderError(
                f"今日头条未返回可解析结果（{detail}）",
                provider=self.name,
                code=(
                    ErrorCode.TIMEOUT
                    if "时间预算不足" in detail
                    else ErrorCode.PARSE_FAILED
                ),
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
                "今日头条结果与查询不相关",
                provider=self.name,
                code=ErrorCode.IRRELEVANT,
            )
        return make_search_results(relevant[:max_results], self.name)

