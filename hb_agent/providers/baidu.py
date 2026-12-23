"""Baidu search provider (desktop page with mobile fallback)."""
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


class BaiduProvider(SearchProvider):
    name = "baidu"

    def search(self, query: str, max_results: int) -> list[SearchResult]:
        from ..webtools import _decode_bytes, parse_baidu_html, query_matches_text

        client = self.client
        errors: list[str] = []
        relevant: list[dict[str, str]] = []
        try:
            response = client._request(
                "GET",
                client.baidu_search_url,
                params={"wd": query, "rn": max_results},
                timeout=client.search_timeout,
            )
        except requests.RequestException as exc:
            raise ProviderError(
                f"百度网络错误: {type(exc).__name__}",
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
                    f"百度 HTTP {response.status_code}",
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
        rows = parse_baidu_html(html)
        if rows:
            relevant = [
                row
                for row in rows
                if query_matches_text(
                    query, row.get("title", ""), row.get("snippet", "")
                )
            ]
        if not relevant and client._could_try(2.0):
            errors.append("桌面页无可用结果")
            try:
                relevant = self._search_mobile(query, max_results)
            except ProviderError as exc:
                errors.append(str(exc))
        elif not relevant:
            errors.append("时间预算不足，未尝试百度移动页")
        if not relevant:
            detail = "；".join(errors) or "未返回结果"
            raise ProviderError(
                f"百度未返回相关结果（{detail}）",
                provider=self.name,
                code=ErrorCode.IRRELEVANT if rows else ErrorCode.NO_RESULTS,
            )
        return make_search_results(relevant[:max_results], self.name)

    def _search_mobile(
        self, query: str, max_results: int
    ) -> list[dict[str, str]]:
        from ..webtools import (
            _decode_bytes,
            parse_baidu_mobile_html,
            query_matches_text,
        )

        client = self.client
        try:
            response = client._request(
                "GET",
                client.baidu_mobile_search_url,
                params={"word": query, "rn": max_results},
                timeout=client.search_timeout,
            )
        except requests.RequestException as exc:
            raise ProviderError(
                f"百度移动页网络错误: {type(exc).__name__}",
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
                    f"百度移动页 HTTP {response.status_code}",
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
        rows = parse_baidu_mobile_html(html)
        if not rows:
            raise ProviderError(
                "百度移动页未返回可解析结果",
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
                "百度移动页结果与查询不相关",
                provider=self.name,
                code=ErrorCode.IRRELEVANT,
            )
        return relevant[:max_results]

