"""Shared contracts for web search and fetch providers."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import time
from typing import Any


class WebError(Exception):
    """Base error for all web operations (also re-exported by webtools)."""


class ErrorCode(str, Enum):
    QUOTA_EXHAUSTED = "quota_exhausted"
    AUTH_FAILED = "auth_failed"
    RATE_LIMITED = "rate_limited"
    BLOCKED = "blocked"
    TIMEOUT = "timeout"
    NETWORK = "network"
    HTTP_ERROR = "http_error"
    PARSE_FAILED = "parse_failed"
    NO_RESULTS = "no_results"
    IRRELEVANT = "irrelevant"
    MISSING_CREDENTIALS = "missing_credentials"
    EMPTY = "empty"
    CIRCUIT_OPEN = "circuit_open"
    UNSUPPORTED = "unsupported"
    BAD_REQUEST = "bad_request"
    UNKNOWN = "unknown"


# A provider hit by one of these errors should not be called again in the same
# run unless the caller explicitly supplies a different credential/endpoint.
TERMINAL_ERROR_CODES = frozenset(
    {
        ErrorCode.QUOTA_EXHAUSTED.value,
        ErrorCode.AUTH_FAILED.value,
        ErrorCode.RATE_LIMITED.value,
        ErrorCode.MISSING_CREDENTIALS.value,
        ErrorCode.BLOCKED.value,
    }
)

RETRYABLE_ERROR_CODES = frozenset(
    {
        ErrorCode.TIMEOUT.value,
        ErrorCode.NETWORK.value,
        ErrorCode.HTTP_ERROR.value,
        ErrorCode.PARSE_FAILED.value,
    }
)


class ProviderError(WebError):
    """An error with a stable machine-readable code and provider attribution."""

    def __init__(
        self,
        message: str,
        *,
        provider: str = "",
        code: ErrorCode | str = ErrorCode.UNKNOWN,
        status: int | None = None,
        retryable: bool | None = None,
    ) -> None:
        super().__init__(message)
        self.provider = provider
        self.code = code.value if isinstance(code, ErrorCode) else str(code)
        self.status = status
        if retryable is None:
            retryable = self.code in RETRYABLE_ERROR_CODES
        self.retryable = bool(retryable)

    @property
    def terminal(self) -> bool:
        return self.code in TERMINAL_ERROR_CODES

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "provider": self.provider,
            "error_code": self.code,
            "retryable": self.retryable,
        }
        if self.status is not None:
            payload["status"] = self.status
        return payload


def http_error_code(status: int, *, operation: str = "search") -> ErrorCode:
    """Map an HTTP status to a stable provider error code."""
    if status == 402:
        return ErrorCode.QUOTA_EXHAUSTED
    if status == 429:
        return ErrorCode.RATE_LIMITED
    if status in (432, 433, 434):
        return ErrorCode.QUOTA_EXHAUSTED
    if status in (401, 403, 451):
        if operation == "fetch":
            return ErrorCode.BLOCKED
        return ErrorCode.AUTH_FAILED
    if status == 400:
        return ErrorCode.BAD_REQUEST
    return ErrorCode.HTTP_ERROR


def request_provider_error(provider: str, exc: Exception, action: str = "request") -> ProviderError:
    """Build a provider error from a requests-level exception."""
    try:
        import requests
    except Exception:  # pragma: no cover - requests is a project dependency
        requests = None  # type: ignore[assignment]
    if requests is not None and isinstance(exc, requests.Timeout):
        return ProviderError(
            f"{provider} {action} timed out: {type(exc).__name__}: {exc}",
            provider=provider,
            code=ErrorCode.TIMEOUT,
            retryable=True,
        )
    return ProviderError(
        f"{provider} {action} failed: {type(exc).__name__}: {exc}",
        provider=provider,
        code=ErrorCode.NETWORK,
        retryable=True,
    )


def elapsed_ms(started: float) -> int:
    return max(0, int((time.monotonic() - started) * 1000))


@dataclass
class SearchResult:
    title: str
    url: str
    snippet: str
    published_at: str
    provider: str

    def as_dict(self) -> dict[str, str]:
        return {
            "title": self.title,
            "url": self.url,
            "snippet": self.snippet,
            "published_at": self.published_at,
            "provider": self.provider,
            "source": self.provider,
        }


def make_search_results(rows: list[dict[str, Any]], provider: str) -> list[SearchResult]:
    """Normalize legacy parser rows into the shared result structure."""
    from ..timeutil import extract_any_date

    results: list[SearchResult] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        title = str(row.get("title") or "").strip()
        url = str(row.get("url") or "").strip()
        if not url:
            continue
        snippet = str(row.get("snippet") or "").strip()
        published_at = str(row.get("published_at") or "").strip()
        if not published_at:
            published_at = extract_any_date(f"{title} {snippet}") or ""
        results.append(
            SearchResult(
                title=title,
                url=url,
                snippet=snippet,
                published_at=published_at,
                provider=provider,
            )
        )
    return results


@dataclass
class FetchResult:
    final_url: str
    status: int | None
    content: str
    content_type: str
    provider: str
    latency_ms: int
    title: str = ""
    published_at: str = ""
    archive_snapshot: str = ""
    archive_url: str = ""
    after_cutoff: bool | None = None
    note: str = ""

    @property
    def url(self) -> str:
        return self.final_url


class BaseProvider:
    """A provider bound to the shared WebClient transport."""

    name = ""

    def __init__(self, client: Any) -> None:
        self.client = client


class SearchProvider(BaseProvider):
    def available(self) -> bool:
        return True

    def unavailable_reason(self) -> str:
        return ""

    def unavailable_code(self) -> ErrorCode:
        return ErrorCode.UNKNOWN

    def search(self, query: str, max_results: int) -> list[SearchResult]:
        raise NotImplementedError


class FetchProvider(BaseProvider):
    def fetch(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        as_of: str | None = None,
    ) -> FetchResult:
        raise NotImplementedError
