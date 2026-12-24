from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from hb_agent.tools import (
    MAX_TOOL_OUTPUT,
    ToolError,
    Toolbox,
    auto_output_candidates,
    fit_json_budget,
    snapshot_files,
    truncate_text,
)


class _StubWeb:
    def __init__(self) -> None:
        self.search_calls = 0
        self.fetch_calls = 0
        self.fail = False
        self.last_max_chars: int | None = None
        self.last_as_of: str | None = None

    def search(self, query: str, max_results: int) -> str:
        self.search_calls += 1
        return json.dumps(
            {
                "query": query,
                "sources": ["stub"],
                "results": [
                    {
                        "title": f"结果 {query}",
                        "url": "https://example.com/a",
                        "snippet": "示例摘要",
                        "source": "stub",
                    }
                ],
            },
            ensure_ascii=False,
        )

    def fetch(
        self,
        url: str,
        max_chars: int,
        as_of: str | None = None,
    ) -> str:
        self.fetch_calls += 1
        self.last_max_chars = max_chars
        self.last_as_of = as_of
        if self.fail:
            raise RuntimeError("403 blocked")
        return json.dumps(
            {
                "url": url,
                "status": 200,
                "source": "direct",
                "content": "示例正文",
                "max_chars": max_chars,
                "as_of": as_of,
            },
            ensure_ascii=False,
        )


class _HugeStubWeb(_StubWeb):
    def fetch(
        self,
        url: str,
        max_chars: int,
        as_of: str | None = None,
    ) -> str:
        self.fetch_calls += 1
        self.last_max_chars = max_chars
        self.last_as_of = as_of
        return json.dumps(
            {
                "url": url,
                "status": 200,
                "source": "direct",
                "content": "HEAD" + ("长正文" * 12_000) + "TAIL",
                "max_chars": max_chars,
                "as_of": as_of,
            },
            ensure_ascii=False,
        )


class ToolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cwd = Path(self.tmp.name).resolve()
        self.toolbox = Toolbox(self.cwd)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_write_read_list(self) -> None:
        message = self.toolbox.execute(
            "write_file",
            {"path": "a/b.txt", "content": "你好"},
        )
        self.assertIn("已写入", message)
        self.assertEqual((self.cwd / "a" / "b.txt").read_text("utf-8"), "你好")
        read = self.toolbox.execute("read_file", {"path": "a/b.txt"})
        self.assertIn("你好", read)
        listed = self.toolbox.execute("list_dir", {"path": "."})
        self.assertIn("a", listed)

    def test_path_must_stay_inside_workspace(self) -> None:
        with self.assertRaises(ToolError):
            self.toolbox.execute(
                "write_file",
                {"path": "../escape.txt", "content": "x"},
            )
        with self.assertRaises(ToolError):
            self.toolbox.execute("read_file", {"path": "missing.txt"})

    def test_runner_trace_is_hidden_and_not_auto_output(self) -> None:
        trace_dir = self.cwd / "题目调用轨迹"
        trace_dir.mkdir()
        trace_file = trace_dir / "trace.json"
        trace_file.write_text("{}", encoding="utf-8")

        before = snapshot_files(self.cwd)
        self.assertNotIn("题目调用轨迹/trace.json", before)
        trace_file.write_text('{"changed": true}', encoding="utf-8")
        self.assertEqual(
            auto_output_candidates(before, self.cwd, {trace_file}),
            [],
        )

        listed = self.toolbox.execute("list_dir", {"path": "."})
        self.assertNotIn("题目调用轨迹", listed)
        for name, arguments in (
            ("read_file", {"path": "题目调用轨迹/trace.json"}),
            ("write_file", {"path": "题目调用轨迹/new.json", "content": "x"}),
            ("list_dir", {"path": "题目调用轨迹"}),
        ):
            with self.subTest(name=name):
                with self.assertRaises(ToolError):
                    self.toolbox.execute(name, arguments)
        self.assertFalse((trace_dir / "new.json").exists())

    def test_configured_protected_paths_are_hidden(self) -> None:
        private = self.cwd / "private"
        private.mkdir()
        private_file = private / "secret.txt"
        private_file.write_text("secret", encoding="utf-8")
        with mock.patch.dict(
            os.environ,
            {"HB_PROTECTED_PATHS": "private"},
            clear=False,
        ):
            toolbox = Toolbox(self.cwd)
            listed = toolbox.execute("list_dir", {"path": "."})
            self.assertNotIn("private", listed)
            with self.assertRaises(ToolError):
                toolbox.execute(
                    "read_file",
                    {"path": "private/secret.txt"},
                )

    def test_run_python(self) -> None:
        result = self.toolbox.execute(
            "run_python",
            {
                "code": (
                    "from pathlib import Path\n"
                    "Path('made.txt').write_text('来自 Python', encoding='utf-8')\n"
                    "print('done')\n"
                )
            },
        )
        self.assertIn("exit_code=0", result)
        self.assertIn("done", result)
        self.assertEqual((self.cwd / "made.txt").read_text("utf-8"), "来自 Python")

    def test_local_compute_timeout_uses_remaining_budget(self) -> None:
        with mock.patch("hb_agent.tools.time.monotonic", return_value=100.0):
            self.toolbox.set_deadline(250.0)
            with mock.patch.object(
                self.toolbox,
                "_run_process",
                return_value="ok",
            ) as runner:
                self.toolbox.execute(
                    "run_python",
                    {"code": "print(1)", "timeout": 600},
                )
                self.assertEqual(runner.call_args.kwargs["timeout"], 150)
                self.toolbox.execute(
                    "run_shell",
                    {"command": "echo ok"},
                )
                self.assertEqual(runner.call_args.kwargs["timeout"], 15)

            self.toolbox.set_deadline(None)
            with mock.patch.object(
                self.toolbox,
                "_run_process",
                return_value="ok",
            ) as runner:
                self.toolbox.execute(
                    "run_python",
                    {"code": "print(1)", "timeout": 600},
                )
                self.assertEqual(runner.call_args.kwargs["timeout"], 600)

    def test_snapshot_and_changed_files(self) -> None:
        before = snapshot_files(self.cwd)
        (self.cwd / "result.csv").write_text("a,b\n1,2\n", encoding="utf-8")
        (self.cwd / "helper.py").write_text("print(1)\n", encoding="utf-8")
        candidates = auto_output_candidates(before, self.cwd, set())
        names = {path.name for path, _ in candidates}
        self.assertEqual(names, {"result.csv", "helper.py"})

    def test_truncate(self) -> None:
        self.assertEqual(truncate_text("short", 20), "short")
        cut = truncate_text("0123456789" * 20, 50)
        self.assertLessEqual(len(cut), 70)
        self.assertIn("已截断", cut)

    def test_web_search_results_are_cached(self) -> None:
        web = _StubWeb()
        self.toolbox.web = web  # type: ignore[assignment]
        first = json.loads(
            self.toolbox.execute(
                "web_search",
                {"query": "缓存测试", "max_results": 3},
            )
        )
        second = json.loads(
            self.toolbox.execute(
                "web_search",
                {"query": "缓存测试", "max_results": 3},
            )
        )
        self.assertEqual(web.search_calls, 1)
        self.assertNotIn("cached", first)
        self.assertTrue(second["cached"])
        self.assertIn("note", second)

    def test_failed_fetch_retries_then_cools_down(self) -> None:
        web = _StubWeb()
        web.fail = True
        self.toolbox.web = web  # type: ignore[assignment]
        now = [1000.0]
        with mock.patch(
            "hb_agent.tools.time",
            SimpleNamespace(monotonic=lambda: now[0]),
        ):
            for _ in range(2):
                with self.assertRaises(ToolError):
                    self.toolbox.execute(
                        "web_fetch",
                        {"url": "https://example.com/broken"},
                    )
            with self.assertRaises(ToolError) as context:
                self.toolbox.execute(
                    "web_fetch",
                    {"url": "https://example.com/broken"},
                )
            self.assertEqual(web.fetch_calls, 2)
            self.assertIn("才允许再次重试", str(context.exception))
            self.assertIn("约 30 秒后", str(context.exception))

            web.fail = False
            now[0] += 31.0
            result = json.loads(
                self.toolbox.execute(
                    "web_fetch",
                    {"url": "https://example.com/broken"},
                )
            )
        self.assertEqual(result["status"], 200)
        self.assertEqual(web.fetch_calls, 3)
        self.assertNotIn(
            ("https://example.com/broken", 12_000, ""),
            self.toolbox._fetch_failures,
        )

    def test_fetch_failure_memory_is_scoped_by_as_of(self) -> None:
        web = _StubWeb()
        web.fail = True
        self.toolbox.web = web  # type: ignore[assignment]
        now = [1000.0]
        with mock.patch(
            "hb_agent.tools.time",
            SimpleNamespace(monotonic=lambda: now[0]),
        ):
            for _ in range(2):
                with self.assertRaises(ToolError):
                    self.toolbox.execute(
                        "web_fetch",
                        {
                            "url": "https://example.com/article",
                            "as_of": "2026-12-09",
                        },
                    )
            with self.assertRaises(ToolError):
                self.toolbox.execute(
                    "web_fetch",
                    {
                        "url": "https://example.com/article",
                        "as_of": "2026-12-09",
                    },
                )
            self.assertEqual(web.fetch_calls, 2)
            web.fail = False
            result = json.loads(
                self.toolbox.execute(
                    "web_fetch",
                    {"url": "https://example.com/article"},
                )
            )
        self.assertEqual(result["status"], 200)
        self.assertIsNone(result["as_of"])
        self.assertEqual(web.fetch_calls, 3)

    def test_fetch_failure_memory_is_scoped_by_max_chars(self) -> None:
        web = _StubWeb()
        web.fail = True
        self.toolbox.web = web  # type: ignore[assignment]
        now = [1000.0]
        with mock.patch(
            "hb_agent.tools.time",
            SimpleNamespace(monotonic=lambda: now[0]),
        ):
            for _ in range(2):
                with self.assertRaises(ToolError):
                    self.toolbox.execute(
                        "web_fetch",
                        {"url": "https://example.com/article"},
                    )
            with self.assertRaises(ToolError):
                self.toolbox.execute(
                    "web_fetch",
                    {"url": "https://example.com/article"},
                )
            self.assertEqual(web.fetch_calls, 2)
            web.fail = False
            result = json.loads(
                self.toolbox.execute(
                    "web_fetch",
                    {
                        "url": "https://example.com/article",
                        "max_chars": 20_000,
                    },
                )
            )
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["max_chars"], 20_000)
        self.assertEqual(web.fetch_calls, 3)

    def test_web_fetch_forwards_as_of_and_aligns_output_cap(self) -> None:
        web = _StubWeb()
        self.toolbox.web = web  # type: ignore[assignment]
        result = json.loads(
            self.toolbox.execute(
                "web_fetch",
                {
                    "url": "https://example.com/article",
                    "max_chars": 30_000,
                    "as_of": " 2026-12-09 ",
                },
            )
        )
        self.assertEqual(web.last_as_of, "2026-12-09")
        self.assertEqual(web.last_max_chars, 20_000)
        self.assertEqual(result["max_chars"], 20_000)
        self.assertEqual(result["as_of"], "2026-12-09")

    def test_expired_deadline_blocks_network_tool(self) -> None:
        web = _StubWeb()
        self.toolbox.web = web  # type: ignore[assignment]
        self.toolbox.set_deadline(time.monotonic() - 1.0)
        with self.assertRaises(ToolError):
            self.toolbox.execute(
                "web_search",
                {"query": "时间预算耗尽测试", "max_results": 3},
            )
        self.assertEqual(web.search_calls, 0)

    def test_fit_json_budget_preserves_metadata_and_is_valid_json(self) -> None:
        data = {
            "status": "partial",
            "coverage": {
                "accepted_count": 1,
                "fetched_count": 2,
            },
            "conflict": True,
            "conflicts": [
                {
                    "metric": "answer_count",
                    "unit": "个",
                    "sources": [
                        "https://example.com/a",
                        "https://example.com/b",
                    ],
                }
            ],
            "url": "https://example.com/a",
            "source": "zhihu",
            "error_code": "quota_exhausted",
            "content": "HEAD" + ("长正文" * 12_000) + "TAIL",
            "results": [
                {
                    "title": f"结果{i}",
                    "url": f"https://example.com/{i}",
                    "snippet": "短摘要",
                }
                for i in range(1_200)
            ],
        }
        raw = json.dumps(data, ensure_ascii=False)
        self.assertGreater(len(raw), MAX_TOOL_OUTPUT)

        fitted = fit_json_budget(raw)
        self.assertLessEqual(len(fitted), MAX_TOOL_OUTPUT)
        parsed = json.loads(fitted)
        for key in (
            "status",
            "coverage",
            "conflict",
            "conflicts",
            "url",
            "source",
            "error_code",
        ):
            self.assertEqual(parsed[key], data[key])
        self.assertTrue(parsed["truncated"])
        self.assertTrue(parsed["omitted_count"] > 0)
        self.assertLess(len(parsed["results"]), len(data["results"]))
        self.assertIn("HEAD", parsed["content"])
        self.assertIn("TAIL", parsed["content"])
        self.assertIn("已截断", parsed["content"])

    def test_fit_json_budget_leaves_short_json_unchanged(self) -> None:
        payload = json.dumps(
            {"status": "ok", "content": "短内容"},
            ensure_ascii=False,
        )
        self.assertEqual(fit_json_budget(payload), payload)

        with self.assertRaises(ToolError):
            fit_json_budget("{" + "x" * MAX_TOOL_OUTPUT)

    def test_json_tool_dispatch_uses_budget(self) -> None:
        payload = json.dumps(
            {
                "status": "ok",
                "content": "HEAD" + ("长文本" * 8_000) + "TAIL",
            },
            ensure_ascii=False,
        )
        handlers = {
            "web_search": "_web_search",
            "web_fetch": "_web_fetch",
            "research": "_research",
            "history": "_history",
            "platform": "_platform",
        }
        for tool_name, handler_name in handlers.items():
            with self.subTest(tool_name=tool_name):
                with mock.patch.object(
                    self.toolbox,
                    handler_name,
                    return_value=payload,
                ):
                    result = self.toolbox.execute(tool_name, {})
                self.assertLessEqual(len(result), MAX_TOOL_OUTPUT)
                parsed = json.loads(result)
                self.assertTrue(parsed["truncated"])
                self.assertEqual(parsed["status"], "ok")

        with mock.patch.object(
            self.toolbox,
            "_run_python",
            return_value="A" * 25_000,
        ):
            result = self.toolbox.execute("run_python", {})
        self.assertLessEqual(len(result), MAX_TOOL_OUTPUT)
        self.assertIn("已截断", result)

    def test_large_fetch_cache_hit_returns_valid_budgeted_json(self) -> None:
        web = _HugeStubWeb()
        self.toolbox.web = web  # type: ignore[assignment]
        arguments = {"url": "https://example.com/huge"}
        first_raw = self.toolbox.execute("web_fetch", arguments)
        second_raw = self.toolbox.execute("web_fetch", arguments)
        self.assertEqual(web.fetch_calls, 1)
        self.assertLessEqual(len(first_raw), MAX_TOOL_OUTPUT)
        self.assertLessEqual(len(second_raw), MAX_TOOL_OUTPUT)
        first = json.loads(first_raw)
        second = json.loads(second_raw)
        self.assertTrue(first["truncated"])
        self.assertTrue(second["cached"])
        self.assertTrue(second["truncated"])
        self.assertIn("HEAD", first["content"])
        self.assertIn("TAIL", first["content"])


if __name__ == "__main__":
    unittest.main()
