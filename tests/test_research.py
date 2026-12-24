from __future__ import annotations

import json
import time
import unittest

from hb_agent.providers.base import ErrorCode, ProviderError
from hb_agent.research import (
    MAX_QUERY_PLANS,
    ResearchEngine,
    _fallback_jobs,
    _primary_jobs,
    plan_queries,
)
from hb_agent.webtools import WebClient


class ResearchPlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.web = WebClient()
        self.web._anysearch_disabled = True
        self.web.tavily_api_key = ""
        self.web.tavily_keyless = False

    def test_primary_jobs_include_toutiao_for_chinese(self) -> None:
        plan = {
            "queries": ["2024年春节档票房"],
            "core": "2024年春节档票房",
        }
        jobs = _primary_jobs(self.web, plan, [])
        self.assertIn(("toutiao", "2024年春节档票房"), jobs)

    def test_primary_jobs_skip_toutiao_for_english(self) -> None:
        plan = {"queries": ["OpenAI latest news"], "core": "OpenAI latest news"}
        jobs = _primary_jobs(self.web, plan, [])
        engines = [engine for engine, _ in jobs]
        self.assertNotIn("toutiao", engines)

    def test_primary_jobs_schedule_tavily_for_first_two_plans(self) -> None:
        self.web.tavily_api_key = "tavily-test-key"
        plan = {
            "queries": ["查询一", "查询二", "查询三", "查询四"],
            "core": "查询一",
        }
        jobs = _primary_jobs(self.web, plan, [])
        tavily_queries = [query for engine, query in jobs if engine == "tavily"]
        self.assertEqual(tavily_queries, ["查询一", "查询二"])

    def test_primary_jobs_skip_tavily_without_key(self) -> None:
        self.web.tavily_api_key = ""
        self.web.tavily_keyless = False
        plan = {"queries": ["查询一"], "core": "查询一"}
        jobs = _primary_jobs(self.web, plan, [])
        engines = [engine for engine, _ in jobs]
        self.assertNotIn("tavily", engines)

    def test_fallback_jobs_include_toutiao_for_chinese(self) -> None:
        plan = {
            "queries": ["2024年春节档票房", "2024春节档总票房"],
            "core": "2024年春节档票房",
        }
        jobs = _fallback_jobs(self.web, plan, set())
        engines = [engine for engine, _ in jobs]
        self.assertIn("toutiao", engines)

    def test_recovery_jobs_include_toutiao_for_chinese_title(self) -> None:
        engine = ResearchEngine(self.web)
        failed = [{"title": "2024年春节档票房破30亿"}]
        jobs = engine._recovery_jobs(failed, set())
        self.assertIn(("toutiao", '"2024年春节档票房破30亿"'), jobs)

    def test_planner_caps_queries_and_keeps_model_supplied_first(self) -> None:
        plan = plan_queries(
            "2024年春节档票房是多少",
            ["2024年春节档总票房", "2024春节档票房破纪录", "额外查询"],
            ["zhihu"],
            "2024-02-18",
        )
        self.assertEqual(len(plan["queries"]), MAX_QUERY_PLANS)
        self.assertEqual(plan["queries"][0], "2024年春节档票房是多少")
        self.assertEqual(plan["queries"][1], "2024年春节档票房")
        self.assertEqual(plan["origins"][:4], ["original", "core", "model", "model"])
        self.assertEqual(plan["as_of"], "2024-02-18")
        self.assertEqual(plan["platforms"], ["zhihu"])

    def test_fallback_skips_only_blocked_jina_engine(self) -> None:
        breaker = self.web._jina_breaker("search:jina-bing")
        breaker.failure()
        breaker.failure()
        plan = {"queries": ["2024年春节档票房"], "core": "2024年春节档票房"}
        jobs = _fallback_jobs(self.web, plan, set())
        engines = {engine for engine, _query in jobs}
        self.assertNotIn("jina-bing", engines)
        self.assertIn("jina-ddg", engines)
        self.assertIn("toutiao", engines)

    def test_select_open_ignores_low_relevance_candidates(self) -> None:
        engine = ResearchEngine(self.web)
        candidates = {
            "https://noise.example/a": {
                "url": "https://noise.example/a",
                "domain": "noise.example",
                "fetched": False,
                "relevance": 0.0,
                "trust": "third-party",
                "engines": ["baidu"],
                "platform": None,
                "after_cutoff": None,
            },
            "https://good.example/b": {
                "url": "https://good.example/b",
                "domain": "good.example",
                "fetched": False,
                "relevance": 0.5,
                "trust": "third-party",
                "engines": ["toutiao"],
                "platform": None,
                "after_cutoff": None,
            },
        }
        selected = engine._select_open(candidates, 2, set())
        self.assertEqual([item["url"] for item in selected], ["https://good.example/b"])

    def test_primary_jobs_respect_provider_status(self) -> None:
        class StatusWeb:
            def search_provider_status(self, engine: str):
                return engine == "tavily", "test status", ""

        plan = {
            "queries": ["查询一", "查询二", "查询三"],
            "core": "查询一",
        }
        jobs = _primary_jobs(StatusWeb(), plan, [])  # type: ignore[arg-type]
        self.assertEqual(
            jobs,
            [("tavily", "查询一"), ("tavily", "查询二")],
        )


class _FakeWeb:
    _anysearch_disabled = True
    _jina_disabled = True

    def __init__(self, rows: list[dict[str, str]] | None = None) -> None:
        self.rows = rows or []
        self.search_calls = 0
        self.deadlines: list[float | None] = []

    def set_deadline(self, deadline: float | None) -> None:
        self.deadlines.append(deadline)

    def search_engine(
        self, engine: str, query: str, max_results: int
    ) -> list[dict[str, str]]:
        self.search_calls += 1
        return self.rows

    def fetch_detail(
        self, url: str, max_chars: int, as_of: str
    ) -> dict[str, object]:
        return {
            "url": url,
            "status": 200,
            "title": "2024年春节档票房80.16亿元创新高",
            "observed_at": "2024-02-18",
            "published_at": "2024-02-18",
            "content": "2024年春节档总票房80.16亿元，观影人次1.63亿。",
            "source": "direct",
        }


class _DroppedOpenedPageWeb(_FakeWeb):
    """The only successfully opened page is ranked below returned evidence."""

    def fetch_detail(
        self, url: str, max_chars: int, as_of: str
    ) -> dict[str, object]:
        if "news.example.com" in url:
            raise RuntimeError("模拟抓取失败")
        return {
            "url": url,
            "status": 200,
            "title": "春节档电影市场观察",
            "observed_at": "2024-02-18",
            "published_at": "2024-02-18",
            "content": "春节档电影市场观察显示，2024年春节档总票房80.16亿元，创历史新高。",
            "source": "direct",
        }


class _NoNumberPageWeb(_FakeWeb):
    def fetch_detail(
        self, url: str, max_chars: int, as_of: str
    ) -> dict[str, object]:
        return {
            "url": url,
            "status": 200,
            "title": "2024年春节档票房观察",
            "observed_at": "2024-02-18",
            "published_at": "2024-02-18",
            "content": "春节档电影市场观察显示，整体表现亮眼。",
            "source": "direct",
        }


class _ConflictingPageWeb(_FakeWeb):
    def fetch_detail(
        self, url: str, max_chars: int, as_of: str
    ) -> dict[str, object]:
        value = "80.16" if "news.example.com" in url else "80.51"
        return {
            "url": url,
            "status": 200,
            "title": "2024年春节档总票房",
            "observed_at": "2024-02-18",
            "published_at": "2024-02-18",
            "content": f"2024年春节档总票房{value}亿元。",
            "source": "direct",
        }


class _NoObservationDateWeb(_FakeWeb):
    def fetch_detail(
        self, url: str, max_chars: int, as_of: str
    ) -> dict[str, object]:
        return {
            "url": url,
            "status": 200,
            "title": "2024年春节档票房80.16亿元创新高",
            "published_at": "2024-02-18",
            "content": "2024年春节档总票房80.16亿元，观影人次1.63亿。",
            "source": "direct",
        }


class _TerminalWeb:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def search_engine(
        self, engine: str, query: str, max_results: int
    ) -> list[dict[str, str]]:
        self.calls.append((engine, query))
        raise ProviderError(
            "限流",
            provider=engine,
            code=ErrorCode.RATE_LIMITED,
            status=429,
        )


class ResearchRunTests(unittest.TestCase):
    def test_expired_deadline_returns_partial_without_network(self) -> None:
        web = _FakeWeb()
        engine = ResearchEngine(web)  # type: ignore[arg-type]
        engine.set_deadline(time.monotonic() - 1.0)
        payload = json.loads(
            engine.run("2024年春节档票房是多少", open_pages=0)
        )
        self.assertEqual(payload["status"], "partial")
        self.assertEqual(web.search_calls, 0)
        self.assertIn(
            "检索时间预算不足，已提前结束并返回现有证据",
            payload["gaps"],
        )
        self.assertEqual(web.deadlines[-1], engine._deadline)

    def test_ready_result_with_relevant_pages(self) -> None:
        rows = [
            {
                "title": "2024年春节档票房80.16亿元创新高",
                "url": "https://news.example.com/a",
                "snippet": "2024年春节档总票房80.16亿元，观影人次1.63亿。",
            },
            {
                "title": "2024年春节档票房收官",
                "url": "https://www.163.com/b",
                "snippet": "2024年春节档票房80.51亿元。",
            },
        ]
        web = _FakeWeb(rows)
        engine = ResearchEngine(web)  # type: ignore[arg-type]
        payload = json.loads(
            engine.run(
                "2024年春节档票房是多少",
                as_of="2024-02-18",
                max_results=4,
                open_pages=2,
            )
        )
        self.assertEqual(payload["status"], "ready")
        self.assertEqual(len(payload["evidence"]), 2)
        self.assertIsNone(web.deadlines[-1])
        self.assertTrue(any(item["fetched"] for item in payload["evidence"]))

    def test_low_relevance_results_are_filtered_with_gap(self) -> None:
        rows = [
            {
                "title": "今日天气晴朗适合出行",
                "url": "https://weather.example.com/1",
                "snippet": "今日气温 20 度，微风。",
            }
        ]
        web = _FakeWeb(rows)
        engine = ResearchEngine(web)  # type: ignore[arg-type]
        payload = json.loads(
            engine.run(
                "2024年春节档票房是多少",
                max_results=4,
                open_pages=0,
            )
        )
        self.assertEqual(payload["evidence"], [])
        self.assertIn("已过滤 1 条低相关候选", payload["gaps"])
        self.assertEqual(payload["status"], "partial")

    def test_unreturned_opened_page_does_not_make_ready(self) -> None:
        rows = [
            {
                "title": f"2024年春节档票房80.16亿元创新高 {index}",
                "url": f"https://news.example.com/a{index}",
                "snippet": "2024年春节档总票房80.16亿元，观影人次1.63亿。",
            }
            for index in range(1, 5)
        ]
        rows.append(
            {
                "title": "春节档电影市场观察",
                "url": "https://other.example.com/b",
                "snippet": "春节档电影市场观察",
            }
        )
        engine = ResearchEngine(_DroppedOpenedPageWeb(rows))  # type: ignore[arg-type]
        payload = json.loads(
            engine.run(
                "2024年春节档票房是多少",
                max_results=4,
                open_pages=2,
            )
        )
        self.assertEqual(payload["coverage"]["opened_count"], 1)
        self.assertEqual(payload["coverage"]["fetched_count"], 0)
        self.assertFalse(any(item["fetched"] for item in payload["evidence"]))
        self.assertEqual(payload["status"], "partial")
        self.assertIn(
            "已打开的原文未进入当前证据列表，返回证据仅有搜索摘要",
            payload["gaps"],
        )

    def test_fetched_page_without_required_number_is_not_ready(self) -> None:
        rows = [
            {
                "title": "2024年春节档票房80.16亿元创新高",
                "url": "https://news.example.com/a",
                "snippet": "2024年春节档总票房80.16亿元，观影人次1.63亿。",
            },
            {
                "title": "2024年春节档票房收官",
                "url": "https://www.163.com/b",
                "snippet": "2024年春节档票房80.51亿元。",
            },
        ]
        engine = ResearchEngine(_NoNumberPageWeb(rows))  # type: ignore[arg-type]
        payload = json.loads(
            engine.run(
                "2024年春节档票房是多少",
                as_of="2024-02-18",
                max_results=4,
                open_pages=1,
            )
        )
        self.assertEqual(payload["status"], "partial")
        self.assertEqual(payload["coverage"]["accepted_count"], 0)
        fetched = [item for item in payload["evidence"] if item["fetched"]]
        self.assertTrue(fetched)
        self.assertFalse(fetched[0]["accepted"])
        self.assertIn("正文未包含所求数值", fetched[0]["acceptance_reasons"])
        self.assertTrue(
            any("证据验收未通过" in gap for gap in payload["gaps"])
        )

    def test_page_without_observation_date_does_not_get_today(self) -> None:
        rows = [
            {
                "title": "2024年春节档票房80.16亿元创新高",
                "url": "https://news.example.com/a",
                "snippet": "2024年春节档总票房80.16亿元。",
            },
        ]
        engine = ResearchEngine(_NoObservationDateWeb(rows))  # type: ignore[arg-type]
        payload = json.loads(
            engine.run(
                "2024年春节档票房是多少",
                as_of="2024-02-18",
                max_results=4,
                open_pages=1,
            )
        )
        self.assertEqual(payload["status"], "partial")
        self.assertEqual(payload["coverage"]["accepted_count"], 0)
        fetched = [item for item in payload["evidence"] if item["fetched"]]
        self.assertTrue(fetched)
        self.assertFalse(fetched[0]["accepted"])
        self.assertFalse(fetched[0].get("observed_at"))
        self.assertIn(
            "缺少可核验的观测日期",
            fetched[0]["acceptance_reasons"],
        )

    def test_conflicting_sources_block_ready_and_are_reported(self) -> None:
        rows = [
            {
                "title": "2024年春节档票房80.16亿元创新高",
                "url": "https://news.example.com/a",
                "snippet": "2024年春节档总票房80.16亿元。",
            },
            {
                "title": "2024年春节档票房80.51亿元收官",
                "url": "https://www.163.com/b",
                "snippet": "2024年春节档总票房80.51亿元。",
            },
        ]
        engine = ResearchEngine(_ConflictingPageWeb(rows))  # type: ignore[arg-type]
        payload = json.loads(
            engine.run(
                "2024年春节档票房是多少",
                as_of="2024-02-18",
                max_results=4,
                open_pages=2,
            )
        )
        self.assertEqual(payload["status"], "partial")
        self.assertTrue(payload["conflict"])
        self.assertEqual(payload["coverage"]["accepted_count"], 0)
        self.assertTrue(payload["conflicts"])
        fetched = [item for item in payload["evidence"] if item["fetched"]]
        self.assertEqual(len(fetched), 2)
        for item in fetched:
            self.assertFalse(item["accepted"])
            self.assertIn(
                "不同来源的同一指标数值冲突",
                item["acceptance_reasons"],
            )
        self.assertTrue(
            any("数值冲突" in gap for gap in payload["gaps"])
        )

    def test_terminal_provider_error_blocks_later_jobs(self) -> None:
        web = _TerminalWeb()
        engine = ResearchEngine(web)  # type: ignore[arg-type]
        stats: dict[str, dict[str, object]] = {}
        engine._run_jobs([("tavily", "查询一")], {}, stats)
        self.assertIn("tavily", engine._blocked_engines)
        self.assertEqual(stats["tavily"]["error_codes"], ["rate_limited"])
        self.assertIn(
            "[rate_limited]",
            str(stats["tavily"]["errors"][0]),
        )
        web.calls.clear()
        engine._run_jobs([("tavily", "查询二")], {}, stats)
        self.assertEqual(web.calls, [])


if __name__ == "__main__":
    unittest.main()
