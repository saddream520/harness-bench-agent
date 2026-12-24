from __future__ import annotations

import unittest
from unittest import mock

from hb_agent.providers.base import (
    ErrorCode,
    FetchResult,
    ProviderError,
    WebError,
)
from hb_agent.providers.fetch_wayback import WaybackFetchProvider
from hb_agent.webtools import WebClient


class _FakeResponse:
    def __init__(self, payload: dict[str, object]) -> None:
        self.status_code = 200
        self._payload = payload

    def json(self) -> dict[str, object]:
        return self._payload

    def close(self) -> None:
        return None


class _FakeWaybackClient:
    def __init__(self, availability: dict[str, object]) -> None:
        self.wayback_available_url = (
            "https://web.archive.org/cdx/search/cdx"
        )
        self.wayback_snapshot_prefix = "https://web.archive.org/web/"
        self.archive_timeout = 5
        self._archive_disabled = False
        self.availability = availability
        self.requests: list[dict[str, object]] = []
        self.archive_failures = 0

    def _could_try(self, minimum: float = 1.0) -> bool:
        return True

    def _request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, object] | None = None,
        timeout: int | None = None,
    ) -> _FakeResponse:
        self.requests.append(
            {
                "method": method,
                "url": url,
                "params": params,
                "timeout": timeout,
            }
        )
        return _FakeResponse(self.availability)

    def _note_archive_failure(self) -> None:
        self.archive_failures += 1


class _FakeDirectFetchProvider:
    calls: list[str] = []
    results: list[FetchResult | Exception] = []

    def __init__(self, client: object) -> None:
        self.client = client

    def fetch(self, url: str, **kwargs: object) -> FetchResult:
        type(self).calls.append(url)
        result = type(self).results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


def _fetch_result(
    final_url: str,
    *,
    provider: str = "direct",
    published_at: str = "",
    archive_snapshot: str = "",
    archive_url: str = "",
) -> FetchResult:
    return FetchResult(
        final_url=final_url,
        status=200,
        content="示例正文",
        content_type="text/html",
        provider=provider,
        latency_ms=1,
        published_at=published_at,
        archive_snapshot=archive_snapshot,
        archive_url=archive_url,
    )


def _availability(timestamp: str = "") -> dict[str, object]:
    if not timestamp:
        return {"archived_snapshots": {}}
    snapshot_url = (
        f"https://web.archive.org/web/{timestamp}id_/"
        "https://example.com/article"
    )
    return {
        "archived_snapshots": {
            "closest": {
                "available": True,
                "timestamp": timestamp,
                "url": snapshot_url,
            }
        }
    }


class WaybackProviderTests(unittest.TestCase):
    def setUp(self) -> None:
        _FakeDirectFetchProvider.calls = []
        _FakeDirectFetchProvider.results = []

    def test_availability_requests_end_of_cutoff_day(self) -> None:
        snapshot_url = (
            "https://web.archive.org/web/20240630120000id_/"
            "https://example.com/article"
        )
        client = _FakeWaybackClient(_availability("20240630120000"))
        _FakeDirectFetchProvider.results.append(
            _fetch_result(
                snapshot_url,
                provider="wayback",
                archive_snapshot="20240630120000",
                archive_url=snapshot_url,
            )
        )
        with mock.patch(
            "hb_agent.providers.fetch_wayback.DirectFetchProvider",
            _FakeDirectFetchProvider,
        ):
            result = WaybackFetchProvider(client).fetch(
                "https://example.com/article",
                as_of="2024-06-30",
            )
        self.assertEqual(
            client.requests[0]["params"],
            {
                "url": "https://example.com/article",
                "timestamp": "20240630235959",
            },
        )
        self.assertEqual(result.archive_snapshot, "20240630120000")
        self.assertEqual(result.archive_url, snapshot_url)
        self.assertEqual(client.archive_failures, 0)

    def test_late_actual_snapshot_is_rejected(self) -> None:
        snapshot_url = (
            "https://web.archive.org/web/20240705120000id_/"
            "https://example.com/article"
        )
        client = _FakeWaybackClient(_availability("20240630120000"))
        _FakeDirectFetchProvider.results.append(
            _fetch_result(snapshot_url, provider="wayback")
        )
        with mock.patch(
            "hb_agent.providers.fetch_wayback.DirectFetchProvider",
            _FakeDirectFetchProvider,
        ):
            with self.assertRaises(ProviderError) as context:
                WaybackFetchProvider(client).fetch(
                    "https://example.com/article",
                    as_of="2024-06-30",
                )
        self.assertEqual(context.exception.code, ErrorCode.NO_RESULTS.value)
        self.assertIn("实际快照时间 2024-07-05", str(context.exception))

    def test_late_closest_falls_back_with_cutoff_stamp(self) -> None:
        client = _FakeWaybackClient(_availability("20240705120000"))
        _FakeDirectFetchProvider.results.append(
            _fetch_result(
                "https://web.archive.org/web/20240705120000id_/"
                "https://example.com/article",
                provider="wayback",
            )
        )
        with mock.patch(
            "hb_agent.providers.fetch_wayback.DirectFetchProvider",
            _FakeDirectFetchProvider,
        ):
            with self.assertRaises(ProviderError):
                WaybackFetchProvider(client).fetch(
                    "https://example.com/article",
                    as_of="2024-06-30",
                )
        self.assertEqual(
            _FakeDirectFetchProvider.calls,
            [
                "https://web.archive.org/web/20240630235959id_/"
                "https://example.com/article"
            ],
        )

    def test_missing_actual_snapshot_timestamp_is_rejected(self) -> None:
        client = _FakeWaybackClient(_availability("20240630120000"))
        _FakeDirectFetchProvider.results.append(
            _fetch_result("https://example.com/article")
        )
        with mock.patch(
            "hb_agent.providers.fetch_wayback.DirectFetchProvider",
            _FakeDirectFetchProvider,
        ):
            with self.assertRaises(ProviderError) as context:
                WaybackFetchProvider(client).fetch(
                    "https://example.com/article",
                    as_of="2024-06-30",
                )
        self.assertEqual(context.exception.code, ErrorCode.NO_RESULTS.value)
        self.assertIn("缺少可核验的快照时间戳", str(context.exception))

    def test_fallback_snapshot_accepts_actual_early_timestamp(self) -> None:
        client = _FakeWaybackClient(_availability())
        snapshot_url = (
            "https://web.archive.org/web/20240630120000id_/"
            "https://example.com/article"
        )
        _FakeDirectFetchProvider.results.append(
            _fetch_result(snapshot_url, provider="wayback")
        )
        with mock.patch(
            "hb_agent.providers.fetch_wayback.DirectFetchProvider",
            _FakeDirectFetchProvider,
        ):
            result = WaybackFetchProvider(client).fetch(
                "https://example.com/article",
                as_of="2024-06-30",
            )
        self.assertEqual(
            _FakeDirectFetchProvider.calls,
            [
                "https://web.archive.org/web/20240630235959id_/"
                "https://example.com/article"
            ],
        )
        self.assertEqual(result.archive_snapshot, "20240630120000")

    def test_without_as_of_uses_availability_timestamp(self) -> None:
        client = _FakeWaybackClient(_availability("20240630120000"))
        _FakeDirectFetchProvider.results.append(
            _fetch_result("https://example.com/article")
        )
        with mock.patch(
            "hb_agent.providers.fetch_wayback.DirectFetchProvider",
            _FakeDirectFetchProvider,
        ):
            result = WaybackFetchProvider(client).fetch(
                "https://example.com/article"
            )
        self.assertNotIn("timestamp", client.requests[0]["params"])
        self.assertEqual(result.archive_snapshot, "20240630120000")


class FetchDetailDateTests(unittest.TestCase):
    def test_snapshot_date_wins_over_later_published_date(self) -> None:
        target = "https://example.com/article"
        snapshot_url = (
            "https://web.archive.org/web/20240630120000id_/"
            f"{target}"
        )
        direct = _fetch_result(target, published_at="2024-07-05")
        snapshot = _fetch_result(
            snapshot_url,
            provider="wayback",
            published_at="2024-07-05",
            archive_snapshot="20240630120000",
            archive_url=snapshot_url,
        )
        client = WebClient()
        with (
            mock.patch(
                "hb_agent.platforms.fetch_platform_url",
                return_value=None,
            ),
            mock.patch(
                "hb_agent.providers.fetch_direct.DirectFetchProvider.fetch",
                return_value=direct,
            ),
            mock.patch(
                "hb_agent.providers.fetch_wayback.WaybackFetchProvider.fetch",
                return_value=snapshot,
            ),
        ):
            payload = client.fetch_detail(
                target,
                max_chars=6500,
                as_of="2024-07-01",
            )
        self.assertEqual(payload["archive_snapshot"], "20240630120000")
        self.assertIs(payload["after_cutoff"], False)

    def test_observed_at_can_establish_effective_date(self) -> None:
        target = "https://example.com/article"
        page = {
            "url": target,
            "status": 200,
            "title": "示例页面",
            "content": "示例正文",
            "source": "direct",
            "observed_at": "2024-06-30",
        }
        client = WebClient()
        with (
            mock.patch(
                "hb_agent.platforms.fetch_platform_url",
                return_value=page,
            ),
            mock.patch(
                "hb_agent.providers.fetch_wayback.WaybackFetchProvider.fetch",
                side_effect=WebError("无存档"),
            ),
        ):
            payload = client.fetch_detail(
                target,
                max_chars=6500,
                as_of="2024-07-01",
            )
        self.assertEqual(payload["observed_at"], "2024-06-30")
        self.assertIs(payload["after_cutoff"], False)


if __name__ == "__main__":
    unittest.main()
