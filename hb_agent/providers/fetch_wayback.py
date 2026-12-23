"""Wayback Machine screenshot provider."""
from __future__ import annotations

import time
from typing import Any

import requests

from .base import (
    ErrorCode,
    FetchProvider,
    FetchResult,
    ProviderError,
    WebError,
    elapsed_ms,
    http_error_code,
)
from .fetch_direct import DirectFetchProvider


class WaybackFetchProvider(FetchProvider):
    name = "wayback"

    def fetch(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        as_of: str | None = None,
    ) -> FetchResult:
        from ..timeutil import normalize_date
        from ..webtools import _short_error

        client = self.client
        started = time.monotonic()
        if not client._could_try(2.0):
            raise ProviderError(
                "时间预算不足",
                provider=self.name,
                code=ErrorCode.TIMEOUT,
                retryable=True,
            )
        if client._archive_disabled:
            raise ProviderError(
                "已熔断",
                provider=self.name,
                code=ErrorCode.CIRCUIT_OPEN,
            )
        as_of_value = normalize_date(as_of) if as_of else ""
        stamp = (
            as_of_value.replace("-", "") + "000000" if as_of_value else ""
        )
        snapshot_url = ""
        snapshot_timestamp = ""
        errors: list[str] = []
        try:
            params: dict[str, Any] = {"url": url}
            if stamp:
                params["timestamp"] = stamp
            response = client._request(
                "GET",
                client.wayback_available_url,
                params=params,
                timeout=client.archive_timeout,
            )
            try:
                if response.status_code >= 400:
                    errors.append(f"availability HTTP {response.status_code}")
                else:
                    try:
                        data = response.json()
                    except ValueError:
                        data = None
                        errors.append("availability 返回非 JSON")
                    if isinstance(data, dict):
                        snapshots = data.get("archived_snapshots")
                        if isinstance(snapshots, dict):
                            closest = snapshots.get("closest") or {}
                            if (
                                isinstance(closest, dict)
                                and closest.get("available")
                                and closest.get("url")
                            ):
                                snapshot_url = str(closest["url"])
                                snapshot_timestamp = str(
                                    closest.get("timestamp") or ""
                                )
                                errors.clear()
            finally:
                response.close()
        except WebError as exc:
            errors.append(str(exc))
        except requests.RequestException as exc:
            errors.append(_short_error(exc))
        if not snapshot_url:
            if errors:
                pass
            else:
                errors.append("无可用快照")
        if not snapshot_url and stamp:
            snapshot_url = (
                client.wayback_snapshot_prefix + stamp + "id_/" + url
            )
            snapshot_timestamp = stamp
        if not snapshot_url:
            client._note_archive_failure()
            raise ProviderError(
                "；".join(errors) or "无可用快照",
                provider=self.name,
                code=ErrorCode.NO_RESULTS,
            )
        try:
            direct = DirectFetchProvider(client).fetch(snapshot_url)
        except ProviderError as exc:
            client._note_archive_failure()
            raise ProviderError(
                f"快照抓取失败: {exc}",
                provider=self.name,
                code=exc.code,
                status=exc.status,
                retryable=exc.retryable,
            ) from exc
        return FetchResult(
            final_url=direct.final_url,
            status=direct.status,
            content=direct.content,
            content_type=direct.content_type,
            provider="wayback",
            latency_ms=elapsed_ms(started),
            title=direct.title,
            published_at=direct.published_at,
            archive_snapshot=snapshot_timestamp or stamp,
            archive_url=snapshot_url,
        )
