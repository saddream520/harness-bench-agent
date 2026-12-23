from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from hb_agent.evidence import (
    REVIEW_MARKER,
    answer_needs_commitment_review,
    build_review_messages,
    commitment_review_enabled,
    parse_commitment_review,
)


class CommitmentDetectionTests(unittest.TestCase):
    def test_chinese_hedges_are_flagged(self) -> None:
        for answer in (
            "无法确认。知乎未登录访问返回 403，因此没有可靠页面证据。",
            "未能确证。现有搜索结果没有一条来源明确支持。",
            "证据不足，暂不能确定。",
        ):
            with self.subTest(answer=answer):
                self.assertTrue(answer_needs_commitment_review(answer))

    def test_conclusion_first_answers_are_not_flagged(self) -> None:
        for answer in (
            "本科（学士阶段）。搜索摘要给出了一条直接线索。",
            "科技领域。现有证据显示该答主长期回答科技类问题。",
            "只能确认作者是大一在校生，学历层次是本科在读。",
        ):
            with self.subTest(answer=answer):
                self.assertFalse(answer_needs_commitment_review(answer))

    def test_english_hedges_are_flagged(self) -> None:
        self.assertTrue(
            answer_needs_commitment_review(
                "Unable to confirm the exact value from available sources."
            )
        )
        self.assertTrue(
            answer_needs_commitment_review(
                "Insufficient evidence to identify the requested field."
            )
        )

    def test_empty_answer_is_not_flagged(self) -> None:
        self.assertFalse(answer_needs_commitment_review(""))
        self.assertFalse(answer_needs_commitment_review("   "))

    def test_review_flag_honors_environment(self) -> None:
        with patch.dict(os.environ, {"HB_COMMITMENT_REVIEW": "0"}):
            self.assertFalse(commitment_review_enabled())
        with patch.dict(os.environ, {"HB_COMMITMENT_REVIEW": "yes"}):
            self.assertTrue(commitment_review_enabled())


class ReviewParsingTests(unittest.TestCase):
    def test_plain_json_commit(self) -> None:
        parsed = parse_commitment_review(
            '{"decision":"commit","answer":"本科（学士阶段）。",'
            '"reason":"已有直接线索。"}'
        )
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["decision"], "commit")
        self.assertEqual(parsed["answer"], "本科（学士阶段）。")

    def test_fenced_json_commit(self) -> None:
        parsed = parse_commitment_review(
            "```json\n"
            '{"decision":"COMMIT","answer":"科技领域。","reason":"ok"}\n'
            "```"
        )
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["decision"], "commit")
        self.assertEqual(parsed["answer"], "科技领域。")

    def test_abstain_can_have_empty_answer(self) -> None:
        parsed = parse_commitment_review(
            '{"decision":"abstain","answer":"","reason":"无候选"}'
        )
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["decision"], "abstain")
        self.assertEqual(parsed["answer"], "")

    def test_invalid_or_incomplete_reviews_are_rejected(self) -> None:
        for content in (
            '{"decision":"commit","answer":"","reason":"x"}',
            '{"decision":"maybe","answer":"x","reason":"x"}',
            '{"decision":"commit","reason":"x"}',
            "not json",
            "",
        ):
            with self.subTest(content=content):
                self.assertIsNone(parse_commitment_review(content))


class ReviewMessageTests(unittest.TestCase):
    def test_review_reuses_history_and_closes_dangling_tool_calls(self) -> None:
        messages = [
            {"role": "system", "content": "system"},
            {"role": "user", "content": "question"},
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "call_a",
                        "type": "function",
                        "function": {"name": "history", "arguments": "{}"},
                    },
                    {
                        "id": "call_b",
                        "type": "function",
                        "function": {"name": "finish", "arguments": "{}"},
                    },
                ],
            },
            {"role": "tool", "tool_call_id": "call_a", "content": "result"},
        ]
        review = build_review_messages(messages, "未能确证。草稿。")
        self.assertEqual(len(review), len(messages) + 2)
        synthetic = review[3]
        self.assertEqual(synthetic["role"], "tool")
        self.assertEqual(synthetic["tool_call_id"], "call_b")
        last = review[-1]
        self.assertEqual(last["role"], "user")
        self.assertIn(REVIEW_MARKER, last["content"])
        self.assertIn("未能确证。草稿。", last["content"])
        self.assertNotIn("tool_call_id", messages[2])


if __name__ == "__main__":
    unittest.main()
