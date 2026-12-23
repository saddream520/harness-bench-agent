"""Direct HTTP fetch provider."""
from __future__ import annotations

import time
from urllib.parse import urlparse

import requests

from .base import (
    FetchProvider,
    FetchResult,
    WebError,
    ErrorCode,
    ProviderError,
    elapsed_ms,
    http_error_code,
)


class DirectFetchProvider(FetchProvider):
    name = "direct"

    def fetch(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        as_of: str | None = None,
    ) -> FetchResult:
        from ..timeutil import extract_any_date
        from ..webtools import (
            MAX_FETCH_BYTES,
            MIN_DIRECT_CHARS,
            _decode_bytes,
            _looks_blocked_page,
            _pdf_text,
            _short_error,
            extract_html_document,
        )

        client = self.client
        started = time.monotonic()
        try:
            client._require_time(0.5)
            timeout = client._http_timeout(client.fetch_timeout)
        except WebError as exc:
            raise ProviderError(
                str(exc),
                provider=self.name,
                code=ErrorCode.TIMEOUT,
                retryable=True,
            ) from exc
        request_kwargs: dict[str, object] = {
            "timeout": timeout,
            "stream": True,
        }
        if headers:
            request_kwargs["headers"] = headers
        try:
            response = client._request("GET", url, **request_kwargs)
        except requests.Timeout as exc:
            raise ProviderError(
                _short_error(exc),
                provider=self.name,
                code=ErrorCode.TIMEOUT,
                retryable=True,
            ) from exc
        except requests.RequestException as exc:
            raise ProviderError(
                _short_error(exc),
                provider=self.name,
                code=ErrorCode.NETWORK,
                retryable=True,
            ) from exc
        try:
            status = response.status_code
            if status >= 400:
                raise ProviderError(
                    f"HTTP {status}",
                    provider=self.name,
                    code=http_error_code(status, operation="fetch"),
                    status=status,
                )
            content_type = response.headers.get("content-type", "").lower()
            chunks: list[bytes] = []
            size = 0
            for chunk in response.iter_content(chunk_size=65536):
                remaining = client._remaining()
                if remaining is not None and remaining <= 0.5:
                    raise ProviderError(
                        "抓取超时（时间预算不足）",
                        provider=self.name,
                        code=ErrorCode.TIMEOUT,
                        retryable=True,
                    )
                if not chunk:
                    continue
                budget = MAX_FETCH_BYTES - size
                if budget <= 0:
                    break
                chunks.append(chunk[:budget])
                size += min(len(chunk), budget)
                if size >= MAX_FETCH_BYTES:
                    break
            raw = b"".join(chunks)
            final_url = response.url or url
            final_type = response.headers.get("content-type", "").lower()
            latency = elapsed_ms(started)
            if "pdf" in final_type or urlparse(final_url).path.lower().endswith(".pdf"):
                text = _pdf_text(raw)
                if not text.strip():
                    raise ProviderError(
                        "PDF 解析为空",
                        provider=self.name,
                        code=ErrorCode.PARSE_FAILED,
                    )
                return FetchResult(
                    final_url=final_url,
                    status=status,
                    content=text,
                    content_type="pdf",
                    provider=self.name,
                    latency_ms=latency,
                    published_at=extract_any_date(text[:1800]),
                )
            text = _decode_bytes(raw, final_type)
            looks_html = (
                "html" in final_type
                or text.lstrip().lower().startswith(("<!doctype html", "<html"))
            )
            if looks_html:
                document = extract_html_document(text)
                title = document["title"]
                body = document["body"]
                published_at = document["published_at"]
                if _looks_blocked_page(title, body, final_url):
                    raise ProviderError(
                        "疑似反爬/登录验证页",
                        provider=self.name,
                        code=ErrorCode.BLOCKED,
                    )
                if len(body) < MIN_DIRECT_CHARS:
                    raise ProviderError(
                        "正文过短",
                        provider=self.name,
                        code=ErrorCode.EMPTY,
                    )
                content = ""
                if title:
                    content += f"# {title}\n"
                content += f"URL: {final_url}\n\n{body}"
                return FetchResult(
                    final_url=final_url,
                    status=status,
                    content=content,
                    content_type="html",
                    provider=self.name,
                    latency_ms=latency,
                    title=title,
                    published_at=published_at,
                )
            if not text.strip():
                raise ProviderError(
                    "响应内容为空",
                    provider=self.name,
                    code=ErrorCode.EMPTY,
                )
            return FetchResult(
                final_url=final_url,
                status=status,
                content=text,
                content_type=final_type or "text",
                provider=self.name,
                latency_ms=latency,
                published_at=extract_any_date(text[:1800]),
            )
        finally:
            response.close()

