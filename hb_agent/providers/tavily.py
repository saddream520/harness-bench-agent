"""Tavily search provider."""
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


class TavilyProvider(SearchProvider):
    name = "tavily"

    def available(self) -> bool:
        return self.client.tavily_available()

    def unavailable_reason(self) -> str:
        client = self.client
        if client._tavily_disabled:
            return client._tavily_disabled_reason or "凭据无效、额度不足或触发限流"
        return (
            "Tavily 未配置 API Key（设置 TAVILY_API_KEY 或 "
            "HB_TAVILY_API_KEY；无 Key 可设置 HB_TAVILY_KEYLESS=1 启用 keyless）"
        )

    def unavailable_code(self) -> ErrorCode:
        return (
            ErrorCode.QUOTA_EXHAUSTED
            if self.client._tavily_disabled
            else ErrorCode.MISSING_CREDENTIALS
        )

    def search(self, query: str, max_results: int) -> list[SearchResult]:
        from ..webtools import _api_error_text, _clean_text, parse_tavily

        client = self.client
        if client._tavily_disabled:
            reason = (
                client._tavily_disabled_reason
                or "凭据无效、额度不足或触发限流"
            )
            raise ProviderError(
                f"Tavily 已停用: {reason}",
                provider=self.name,
                code=ErrorCode.QUOTA_EXHAUSTED,
            )
        keyless = not bool(client.tavily_api_key)
        if keyless and not client.tavily_keyless:
            raise ProviderError(
                "Tavily 未配置 API Key（设置 TAVILY_API_KEY 或 "
                "HB_TAVILY_API_KEY；无 Key 可设置 HB_TAVILY_KEYLESS=1 "
                "启用 keyless）",
                provider=self.name,
                code=ErrorCode.MISSING_CREDENTIALS,
            )
        try:
            count = max(1, min(int(max_results), 20))
        except (TypeError, ValueError):
            count = 10
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if keyless:
            headers["X-Tavily-Access-Mode"] = "keyless"
        else:
            headers["Authorization"] = f"Bearer {client.tavily_api_key}"
        body = {
            "query": query,
            "max_results": count,
            "search_depth": "basic",
            "include_answer": False,
            "include_raw_content": False,
            "include_published_date": True,
        }
        try:
            response = client._request(
                "POST",
                client.tavily_search_url,
                json=body,
                timeout=client.search_timeout,
                headers=headers,
            )
        except requests.RequestException as exc:
            code = (
                ErrorCode.TIMEOUT
                if isinstance(exc, requests.Timeout)
                else ErrorCode.NETWORK
            )
            raise ProviderError(
                f"Tavily 网络错误: {type(exc).__name__}",
                provider=self.name,
                code=code,
                retryable=True,
            ) from exc
        try:
            status = response.status_code
            if status >= 400:
                try:
                    error_body = response.json()
                except ValueError:
                    error_body = None
                message = _api_error_text(error_body)
                if not message:
                    message = _clean_text(response.text[:240])
                if status in {401, 403, 429, 432, 433}:
                    client._disable_tavily(
                        f"HTTP {status}" + (f": {message}" if message else "")
                    )
                label = "Tavily keyless" if keyless else "Tavily"
                raise ProviderError(
                    f"{label} HTTP {status}"
                    + (f": {message[:200]}" if message else ""),
                    provider=self.name,
                    code=(
                        ErrorCode.MISSING_CREDENTIALS
                        if status == 401 and not message
                        else http_error_code(status)
                    ),
                    status=status,
                )
            try:
                data = response.json()
            except ValueError as exc:
                raise ProviderError(
                    "Tavily 返回非 JSON",
                    provider=self.name,
                    code=ErrorCode.PARSE_FAILED,
                ) from exc
        finally:
            response.close()
        rows = parse_tavily(data)
        if not rows:
            message = _api_error_text(data)
            if message:
                raise ProviderError(
                    f"Tavily 无结果: {message[:180]}",
                    provider=self.name,
                    code=ErrorCode.NO_RESULTS,
                )
            raise ProviderError(
                "Tavily 无结果",
                provider=self.name,
                code=ErrorCode.NO_RESULTS,
            )
        return make_search_results(rows[:max_results], self.name)

