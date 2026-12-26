from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hb_agent.redact import Redactor
from hb_agent.trace import TraceWriter, validate_trace_file


class TraceJsonlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name).resolve()

    def test_writer_escapes_unicode_line_separators_and_round_trips(self) -> None:
        payload = "前文\u0085中段\u2028后段\u2029结尾"
        trace = TraceWriter(self.directory, Redactor([]))
        self.addCleanup(trace.close)
        trace.user(payload)
        trace.tool("run_python", {"code": payload}, payload)
        trace.close()

        raw = trace.path.read_bytes().decode("utf-8")
        for separator in ("\u0085", "\u2028", "\u2029"):
            self.assertNotIn(separator, raw)
        for escape in ("\\u0085", "\\u2028", "\\u2029"):
            self.assertIn(escape, raw)
        self.assertEqual(raw.count("\n"), 2)
        validate_trace_file(trace.path)
        records = [json.loads(line) for line in raw.split("\n") if line]
        self.assertEqual(records[0]["content"], payload)
        self.assertEqual(records[1]["result"], payload)

    def test_validator_accepts_legacy_record_with_raw_unicode_separators(
        self,
    ) -> None:
        records = [
            {
                "seq": 0,
                "turn": 1,
                "time": 1,
                "role": "user",
                "content": "题目",
            },
            {
                "seq": 1,
                "turn": 1,
                "time": 2,
                "role": "tool",
                "name": "run_python",
                "arguments": {"code": "print(bytes([133]))"},
                "result": "before\u0085middle\u2028after\u2029end",
            },
        ]
        path = self.directory / "legacy.jsonl"
        text = "\n".join(
            json.dumps(record, ensure_ascii=False, separators=(",", ":"))
            for record in records
        ) + "\n"
        with path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        self.assertEqual(text.count("\n"), 2)
        self.assertEqual(len(text.splitlines()), 5)

        validate_trace_file(path)

    def test_validator_rejects_a_real_record_split_on_an_empty_line(self) -> None:
        path = self.directory / "broken.jsonl"
        content = (
            '{"seq":0,"turn":1,"time":1,"role":"user","content":"题"}\n'
            '\n'
            '{"seq":1,"turn":1,"time":2,"role":"assistant","content":"答"}\n'
        )
        path.write_bytes(content.encode("utf-8"))

        with self.assertRaisesRegex(ValueError, "trace 第 2 行是空行"):
            validate_trace_file(path)


if __name__ == "__main__":
    unittest.main()
