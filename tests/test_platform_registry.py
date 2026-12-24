from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from hb_agent.history import HistoryResolver
from hb_agent.platform_registry import (
    PLATFORM_STATUSES,
    PlatformAdapter,
    PlatformError,
    PlatformRegistry,
)
from hb_agent.prompt import build_system_prompt
from hb_agent.tool_registry import build_tool_schemas
from hb_agent.tools import ToolError, Toolbox


class FakeAdapter(PlatformAdapter):
    platform = "demo"
    display_name = "演示平台"
    aliases = ("演示",)
    hosts = ("demo.example.com",)
    actions = ("find", "observe")
    credential = "none"

    def __init__(
        self,
        candidates: list[dict[str, Any]] | None = None,
        metrics: dict[str, Any] | None = None,
        error: PlatformError | None = None,
    ) -> None:
        super().__init__(object())
        self.candidates = candidates or []
        self.metrics = metrics or {}
        self.error = error
        self.find_calls: list[tuple[str, int]] = []
        self.observe_calls: list[tuple[str, list[str] | None]] = []

    def find(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        self.find_calls.append((query, limit))
        if self.error:
            raise self.error
        return self.candidates[:limit]

    def observe(
        self, target: str, metrics: list[str] | None = None
    ) -> dict[str, Any]:
        self.observe_calls.append((target, metrics))
        if self.error:
            raise self.error
        return {
            "target": {"url": target, "name": "演示账号"},
            "metrics": self.metrics,
            "metric_labels": {"followers": "粉丝", "likes": "点赞"},
            "source": "demo-api",
            "source_url": target,
            "observed_at": "2026-12-20",
        }


class PlatformRegistryTests(unittest.TestCase):
    def test_capabilities_supports_alias_and_lists_actions(self) -> None:
        registry = PlatformRegistry(object())
        adapter = FakeAdapter()
        registry.register(adapter)
        result = registry.capabilities("演示")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["platform"], "demo")
        record = result["platforms"][0]
        self.assertEqual(record["actions"], ["find", "observe"])
        self.assertEqual(record["credential"], "none")
        self.assertEqual(result["statuses"], list(PLATFORM_STATUSES))
        self.assertEqual(registry.capabilities("missing")["status"], "unsupported")

    def test_find_requires_one_candidate_or_returns_ambiguous(self) -> None:
        registry = PlatformRegistry(object())
        adapter = FakeAdapter(
            candidates=[
                {"id": "1", "name": "账号 A", "url": "https://demo.example.com/a"},
                {"id": "2", "name": "账号 B", "url": "https://demo.example.com/b"},
            ]
        )
        registry.register(adapter)
        result = registry.find("演示", "账号", limit=2)
        self.assertEqual(result["status"], "ambiguous")
        self.assertEqual(result["count"], 2)
        self.assertTrue(result["fallback"])
        self.assertEqual(result["candidates"][0]["platform"], "demo")
        adapter.candidates = adapter.candidates[:1]
        self.assertEqual(registry.find("demo", "账号 A")["status"], "ok")
        adapter.candidates = []
        missing = registry.find("demo", "账号")
        self.assertEqual(missing["status"], "not_found")
        self.assertEqual(missing["count"], 0)

    def test_unknown_platform_and_invalid_params_return_errors(self) -> None:
        registry = PlatformRegistry(object())
        result = registry.find("unknown", "query")
        self.assertEqual(result["status"], "unsupported")
        self.assertEqual(result["candidates"], [])
        self.assertEqual(registry.observe("https://unknown.example/x")["status"], "unsupported")
        with self.assertRaises(ValueError):
            registry.find("missing", "")
        with self.assertRaises(ValueError):
            registry.find("missing", "q", 0)
        with self.assertRaises(ValueError):
            registry.observe("")
        with self.assertRaises(ValueError):
            registry.observe("https://demo.example.com/u", metrics=[""])

    def test_default_registry_registers_only_implemented_actions(self) -> None:
        registry = PlatformRegistry.default(object())
        result = registry.capabilities("知乎")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["platform"], "zhihu")
        self.assertEqual(result["platforms"][0]["actions"], ["find", "observe"])
        weibo = registry.capabilities("微博")["platforms"][0]
        self.assertEqual(weibo["actions"], ["find", "observe"])
        expected = {
            "知乎": ["find", "observe"],
            "微博": ["find", "observe"],
            "B站": ["find", "observe"],
            "微信": ["find"],
            "抖音": ["find"],
            "小红书": ["find"],
            "头条": ["find"],
        }
        capabilities = registry.capabilities()
        actual = {
            item["display_name"]: item["actions"]
            for item in capabilities["platforms"]
        }
        self.assertEqual(actual, expected)

    def test_observe_routes_by_longest_host_and_filters_metrics(self) -> None:
        registry = PlatformRegistry(object())
        base = FakeAdapter(metrics={"followers": 123, "likes": 7})
        base.platform = "base"
        base.aliases = ()
        base.hosts = ("example.com",)
        child = FakeAdapter(metrics={"followers": 456, "likes": 8})
        child.platform = "child"
        child.aliases = ()
        child.hosts = ("sub.example.com",)
        registry.register(base)
        registry.register(child)
        result = registry.observe(
            "https://sub.example.com/profile", metrics=["粉丝"]
        )
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["platform"], "child")
        self.assertEqual(result["metrics"], {"followers": 456})
        self.assertEqual(result["metric_labels"], {"followers": "粉丝"})
        self.assertEqual(result["observed_at"], "2026-12-20")
        self.assertEqual(child.observe_calls[-1], ("https://sub.example.com/profile", ["粉丝"]))
        no_filter = registry.observe("https://example.com/profile")
        self.assertEqual(no_filter["platform"], "base")
        self.assertEqual(no_filter["metrics"], {"followers": 123, "likes": 7})

    def test_observe_unknown_metric_lists_available_labels(self) -> None:
        registry = PlatformRegistry(object())
        registry.register(FakeAdapter(metrics={"followers": 123, "likes": 7}))
        result = registry.observe(
            "https://demo.example.com/u/1", metrics=["missing_metric"]
        )
        self.assertEqual(result["status"], "unsupported")
        self.assertIn("粉丝", result["detail"])
        self.assertIn("followers", result["detail"])

    def test_adapter_errors_map_to_unified_status_and_fallback(self) -> None:
        for status, fragment in (
            ("needs_auth", "登录"),
            ("rate_limited", "限流"),
            ("unavailable", "不可用"),
        ):
            registry = PlatformRegistry(object())
            registry.register(FakeAdapter(error=PlatformError(status, "adapter detail")))
            result = registry.observe("https://demo.example.com/u/1")
            self.assertEqual(result["status"], status)
            self.assertEqual(result["detail"], "adapter detail")
            self.assertIn(fragment, result["fallback"])

    def test_duplicate_platform_or_alias_is_rejected(self) -> None:
        registry = PlatformRegistry(object())
        registry.register(FakeAdapter())
        duplicate = FakeAdapter()
        duplicate.platform = "demo2"
        duplicate.aliases = ("演示",)
        with self.assertRaises(ValueError):
            registry.register(duplicate)

    def test_toolbox_caches_repeated_platform_requests(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            toolbox = Toolbox(Path(temp_dir))
            registry = PlatformRegistry(object())
            adapter = FakeAdapter(
                candidates=[
                    {"id": "1", "name": "账号 A", "url": "https://demo.example.com/a"}
                ]
            )
            registry.register(adapter)
            toolbox.platform_registry = registry
            args = {"action": "find", "platform": "demo", "query": "账号 A"}
            first = json.loads(toolbox.execute("platform", args))
            second = json.loads(toolbox.execute("platform", args))
            self.assertEqual(first["status"], "ok")
            self.assertTrue(second.get("cached"))
            self.assertEqual(len(adapter.find_calls), 1)

    def test_platform_schema_is_registered(self) -> None:
        schemas = build_tool_schemas(PlatformRegistry.default(object()))
        names = [item["function"]["name"] for item in schemas]
        self.assertIn("platform", names)
        schema = next(
            item
            for item in schemas
            if item["function"]["name"] == "platform"
        )
        actions = schema["function"]["parameters"]["properties"]["action"]["enum"]
        self.assertEqual(actions, ["capabilities", "find", "observe"])

    def test_schema_and_prompt_follow_registered_adapter_actions(self) -> None:
        registry = PlatformRegistry(object())
        adapter = FakeAdapter()
        adapter.platform = "obs"
        adapter.display_name = "观测平台"
        adapter.aliases = ()
        adapter.hosts = ("obs.example.com",)
        adapter.actions = ("observe",)
        registry.register(adapter)

        guidance = registry.prompt_guidance()
        self.assertIn("观测平台", guidance)
        self.assertIn("observe", guidance)
        self.assertNotIn("find", guidance)
        prompt = build_system_prompt(guidance)
        self.assertIn("观测平台", prompt)
        self.assertNotIn("find", prompt)

        schema = next(
            item
            for item in build_tool_schemas(registry)
            if item["function"]["name"] == "platform"
        )
        properties = schema["function"]["parameters"]["properties"]
        self.assertEqual(
            properties["action"]["enum"], ["capabilities", "observe"]
        )
        self.assertNotIn("query", properties)
        self.assertIn("obs", properties["platform"]["description"])

        with tempfile.TemporaryDirectory() as temp_dir:
            toolbox = Toolbox(Path(temp_dir))
            toolbox.platform_registry = registry
            with self.assertRaises(ToolError) as raised:
                toolbox.execute(
                    "platform",
                    {"action": "find", "platform": "obs", "query": "测试"},
                )
        self.assertIn("未实现", str(raised.exception))

    def test_legacy_adapter_and_history_share_the_registry(self) -> None:
        page = {
            "url": "https://www.zhihu.com/people/demo",
            "source": "zhihu-api",
            "title": "演示用户",
            "metrics": {"answer_count": 123, "follower_count": 9},
            "metric_labels": {
                "answer_count": "回答数",
                "follower_count": "关注者数",
            },
        }
        with patch(
            "hb_agent.platforms.fetch_platform_url", return_value=page
        ):
            registry = PlatformRegistry.default(object())
            observed = registry.observe(
                "https://www.zhihu.com/people/demo",
                metrics=["回答数"],
            )
            self.assertEqual(observed["status"], "ok")
            self.assertEqual(observed["metrics"], {"answer_count": 123})
            resolver = HistoryResolver(object())
            payload = json.loads(
                resolver.resolve(
                    {
                        "mode": "point_in_time",
                        "target": "某用户回答数",
                        "as_of": "2026-12-01",
                        "source_url": "https://www.zhihu.com/people/demo",
                        "metric": "回答数",
                    }
                )
            )
            self.assertEqual(payload["status"], "partial")
            self.assertIsNone(payload["value"])
            self.assertEqual(payload["platform_observation"]["value"], 123)


if __name__ == "__main__":
    unittest.main()
