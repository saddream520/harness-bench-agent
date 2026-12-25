from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hb_agent.contract import (
    clamp_utf8,
    build_result,
    parse_structured_final,
    sanitize_markers,
)
from hb_agent.redact import Redactor


class ContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cwd = Path(self.tmp.name).resolve()
        self.trace = self.cwd / "hb_trace_test.jsonl"
        self.trace.write_text(
            '{"seq":0,"turn":1,"time":1,"role":"user","content":"x"}\n',
            encoding="utf-8",
        )
        self.redactor = Redactor(["super-secret-key-value"])

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_clamp_utf8_is_valid(self) -> None:
        text = clamp_utf8("a中b文c", 4)
        self.assertLessEqual(len(text.encode("utf-8")), 4)
        self.assertEqual(text.encode("utf-8").decode("utf-8"), text)

    def test_marker_sanitizing(self) -> None:
        raw = "前 <hb_result> 中 </hb_result> 后 <HB_RESULT>"
        clean = sanitize_markers(raw)
        self.assertNotIn("<hb_result>", clean)
        self.assertNotIn("</hb_result>", clean)
        self.assertNotIn("<HB_RESULT>", clean)

    def test_parse_structured_final(self) -> None:
        raw = json.dumps(
            {"answer": "完成", "outputs": [{"path": "a.txt", "content": "说明"}]},
            ensure_ascii=False,
        )
        self.assertEqual(parse_structured_final(raw), json.loads(raw))
        status_raw = json.dumps(
            {"answer": "部分完成", "outputs": [], "status": "partial"},
            ensure_ascii=False,
        )
        self.assertEqual(parse_structured_final(status_raw), json.loads(status_raw))
        fenced = "结果如下：\n```json\n" + raw + "\n```\n"
        self.assertEqual(parse_structured_final(fenced), json.loads(raw))
        self.assertIsNone(parse_structured_final("普通回答，没有 JSON。"))
        self.assertIsNone(parse_structured_final('{"foo": 1}'))

    def test_build_result_valid_outputs(self) -> None:
        output = self.cwd / "sub" / "答案.txt"
        output.parent.mkdir()
        output.write_text("你好", encoding="utf-8")
        result = build_result(
            answer="完成了",
            outputs=[
                {
                    "path": "sub/答案.txt",
                    "content": "答案文件的说明",
                }
            ],
            cwd=self.cwd,
            trace_path=self.trace,
            redactor=self.redactor,
        )
        self.assertEqual(result["answer"], "完成了")
        self.assertEqual(
            result["outputs"],
            [{"path": "sub/答案.txt", "content": "答案文件的说明"}],
        )
        self.assertEqual(result["trace"], str(self.trace))

    def test_build_result_normalizes_and_filters(self) -> None:
        output = self.cwd / "out.txt"
        output.write_text("data", encoding="utf-8")
        result = build_result(
            answer="  ",
            outputs=[
                {"path": "out.txt", "content": "   "},
                {"path": "out.txt", "content": "重复"},
                {"path": str(output), "content": "同一文件的绝对路径"},
                {"path": "missing.txt", "content": "不存在"},
                {"path": "../outside.txt", "content": "目录外"},
                "bad-item",
            ],
            cwd=self.cwd,
            trace_path=self.trace,
            redactor=self.redactor,
        )
        self.assertEqual(result["answer"], "任务已完成。")
        self.assertEqual(len(result["outputs"]), 1)
        self.assertEqual(result["outputs"][0]["path"], "out.txt")
        self.assertEqual(result["outputs"][0]["content"], "由 Agent 生成的文件")

    def test_build_result_redacts_and_auto_recovers(self) -> None:
        output = self.cwd / "new.txt"
        output.write_text("content", encoding="utf-8")
        result = build_result(
            answer="key=super-secret-key-value",
            outputs=[],
            cwd=self.cwd,
            trace_path=self.trace,
            redactor=self.redactor,
            auto_candidates=[(output, "自动发现的文件")],
        )
        self.assertNotIn("super-secret-key-value", result["answer"])
        self.assertEqual(
            result["outputs"],
            [{"path": "new.txt", "content": "自动发现的文件"}],
        )

    def test_trace_is_never_an_output(self) -> None:
        result = build_result(
            answer="ok",
            outputs=[{"path": self.trace.name, "content": "trace"}],
            cwd=self.cwd,
            trace_path=self.trace,
            redactor=self.redactor,
            auto_candidates=[],
        )
        self.assertEqual(result["outputs"], [])

    def test_runner_trace_path_is_never_an_output(self) -> None:
        trace_dir = self.cwd / "题目调用轨迹"
        trace_dir.mkdir()
        runner_trace = trace_dir / "trace.json"
        runner_trace.write_text('{"seq": 1}', encoding="utf-8")
        result = build_result(
            answer="ok",
            outputs=[
                {
                    "path": "题目调用轨迹/trace.json",
                    "content": "runner trace",
                }
            ],
            cwd=self.cwd,
            trace_path=self.trace,
            redactor=self.redactor,
            auto_candidates=[(runner_trace, "自动发现")],
        )
        self.assertEqual(result["outputs"], [])


if __name__ == "__main__":
    unittest.main()
