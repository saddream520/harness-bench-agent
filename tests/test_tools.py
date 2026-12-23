from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from hb_agent.tools import (
    ToolError,
    Toolbox,
    auto_output_candidates,
    snapshot_files,
    truncate_text,
)


class _StubWeb:
    def __init__(self) -> None:
        self.search_calls = 0
        self.fetch_calls = 0
        self.fail = False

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

    def fetch(self, url: str, max_chars: int) -> str:
        self.fetch_calls += 1
        if self.fail:
            raise RuntimeError("403 blocked")
        return json.dumps(
            {
                "url": url,
                "status": 200,
                "source": "direct",
                "content": "示例正文",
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

    def test_failed_fetch_is_not_retried(self) -> None:
        web = _StubWeb()
        web.fail = True
        self.toolbox.web = web  # type: ignore[assignment]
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
        self.assertEqual(web.fetch_calls, 1)
        self.assertIn("已抓取失败", str(context.exception))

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


if __name__ == "__main__":
    unittest.main()
