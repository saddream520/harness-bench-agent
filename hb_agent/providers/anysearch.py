"""AnySearch search provider."""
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


class AnySearchProvider(SearchProvider):
    name = "anysearch"

    def available(self) -> bool:
        return not bool(self.client._anysearch_disabled)

    def unavailable_reason(self) -> str:
        return "AnySearch 免费额度已耗尽或凭据无效，已停用"

    def unavailable_code(self) -> ErrorCode:
        return ErrorCode.QUOTA_EXHAUSTED

    def search(self, query: str, max_results: int) -> list[SearchResult]:
        from ..webtools import _clean_text, parse_anysearch

        client = self.client
        if client._anysearch_disabled:
            raise ProviderError(
                "AnySearch 免费额度已耗尽或凭据无效，已停用",
                provider=self.name,
                code=ErrorCode.QUOTA_EXHAUSTED,
                retryable=False,
            )
        headers = {"Accept": "application/json"}
        if client.anysearch_key:
            headers["Authorization"] = f"Bearer {client.anysearch_key}"
        try:
            response = client._request(
                "POST",
                client.anysearch_url,
                json={"query": query, "max_results": max_results},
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
                f"AnySearch 网络错误: {type(exc).__name__}",
                provider=self.name,
                code=code,
                retryable=True,
            ) from exc
        try:
            if response.status_code >= 400:
                if response.status_code in {401, 402, 403, 429}:
                    client._anysearch_disabled = True
                message = _clean_text(response.text[:200])
                raise ProviderError(
                    f"AnySearch HTTP {response.status_code}: {message}",
                    provider=self.name,
                    code=http_error_code(response.status_code),
                    status=response.status_code,
                )
            try:
                data = response.json()
            except ValueError as exc:
                raise ProviderError(
                    "AnySearch 返回非 JSON",
                    provider=self.name,
                    code=ErrorCode.PARSE_FAILED,
                ) from exc
        finally:
            response.close()
        rows = parse_anysearch(data)
        if not rows:
            message = ""
            quota = False
            if isinstance(data, dict):
                message = _clean_text(
                    data.get("message") or data.get("error") or ""
                )
                quota = "quota" in message.lower() or "额度" in message
                if quota:
                    client._anysearch_disabled = True
            if message:
                raise ProviderError(
                    f"AnySearch 无结果: {message[:180]}",
                    provider=self.name,
                    code=(
                        ErrorCode.QUOTA_EXHAUSTED
                        if quota
                        else ErrorCode.NO_RESULTS
                    ),
                )
            raise ProviderError(
                "AnySearch 无结果",
                provider=self.name,
                code=ErrorCode.NO_RESULTS,
            )
        return make_search_results(rows[:max_results], self.name)

