from __future__ import annotations

import json
import os
import unittest
from unittest.mock import patch

from hb_agent.context import (
    MAX_CONTEXT_TOKEN_LIMIT,
    ContextPolicy,
    compact_messages,
    estimate_messages_tokens,
    estimate_text_tokens,
)


class ContextTests(unittest.TestCase):
    def test_token_estimate_handles_empty_text_and_cjk(self) -> None:
        self.assertEqual(estimate_text_tokens(""), 0)
        self.assertGreaterEqual(estimate_text_tokens("你好世界"), 4)
        self.assertLess(
            estimate_text_tokens("abcd"),
            estimate_text_tokens("你好世界"),
        )

    def test_image_payload_is_not_counted_as_text_tokens(self) -> None:
        messages = [
            {
                "role": "user",
                "content": [
                    {
                        "type": "image_url",
                        "image_url": {
                            "url": "data:image/png;base64," + "A" * 100_000
                        },
                    },
                    {"type": "text", "text": "请看这张图"},
                ],
            }
        ]
        estimated = estimate_messages_tokens(messages)
        self.assertGreaterEqual(estimated, 1000)
        self.assertLess(estimated, 3000)

    def test_compaction_preserves_protocol_and_recent_tool_result(self) -> None:
        messages = [
            {"role": "system", "content": "规则"},
            {"role": "user", "content": "问题"},
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "read_file", "arguments": "{}"},
                    }
                ],
            },
            {
                "role": "tool",
                "tool_call_id": "call_1",
                "content": "旧" * 10_000,
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "call_2",
                        "type": "function",
                        "function": {"name": "read_file", "arguments": "{}"},
                    }
                ],
            },
            {
                "role": "tool",
                "tool_call_id": "call_2",
                "content": "新" * 200,
            },
        ]
        before = estimate_messages_tokens(messages)
        changed, after = compact_messages(
            messages,
            before - 2_000,
            keep_recent=1,
        )
        self.assertEqual(changed, 1)
        self.assertLess(after, before)
        self.assertEqual(len(messages), 6)
        self.assertIn("上下文压缩", messages[3]["content"])
        self.assertLess(len(messages[3]["content"]), 5_000)
        self.assertEqual(messages[5]["content"], "新" * 200)
        self.assertEqual(messages[2]["tool_calls"][0]["id"], "call_1")
        self.assertEqual(messages[4]["tool_calls"][0]["id"], "call_2")
        self.assertEqual(messages[3]["tool_call_id"], "call_1")
        self.assertEqual(messages[5]["tool_call_id"], "call_2")

    def test_oversized_tool_arguments_keep_call_identity(self) -> None:
        messages = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "write_file",
                            "arguments": json.dumps(
                                {"path": "a.txt", "content": "中" * 5_000}
                            ),
                        },
                    }
                ],
            },
            {"role": "tool", "tool_call_id": "call_1", "content": "ok"},
        ]
        changed, _ = compact_messages(messages, 1)
        self.assertGreaterEqual(changed, 1)
        call = messages[0]["tool_calls"][0]
        self.assertEqual(call["id"], "call_1")
        self.assertEqual(call["function"]["name"], "write_file")
        self.assertEqual(
            json.loads(call["function"]["arguments"]),
            {"_context_compacted": True},
        )

    def test_oversized_assistant_text_is_compacted_as_last_resort(self) -> None:
        messages = [
            {"role": "system", "content": "规则"},
            {"role": "user", "content": "问题"},
            {"role": "assistant", "content": "旧" * 5_000},
            {"role": "user", "content": "继续"},
            {"role": "assistant", "content": "新" * 100},
        ]
        changed, _ = compact_messages(messages, 1)
        self.assertGreaterEqual(changed, 1)
        self.assertIn("上下文压缩", messages[2]["content"])
        self.assertEqual(len(messages), 5)

    def test_compaction_is_a_noop_when_under_target(self) -> None:
        messages = [
            {"role": "system", "content": "规则"},
            {"role": "user", "content": "问题"},
        ]
        before = estimate_messages_tokens(messages)
        changed, after = compact_messages(messages, 1_000_000)
        self.assertEqual(changed, 0)
        self.assertEqual(after, before)

    def test_policy_reads_environment_and_clamps_values(self) -> None:
        with patch.dict(
            os.environ,
            {
                "HB_CONTEXT_TOKENS": "123456",
                "HB_MAX_TOOL_CALLS_PER_STEP": "3",
            },
        ):
            policy = ContextPolicy.from_env()
        self.assertEqual(policy.token_limit, 123456)
        self.assertEqual(policy.max_tool_calls_per_step, 3)

        with patch.dict(
            os.environ,
            {
                "HB_CONTEXT_TOKENS": "999999999",
                "HB_MAX_TOOL_CALLS_PER_STEP": "0",
            },
        ):
            clamped = ContextPolicy.from_env()
        self.assertEqual(clamped.token_limit, MAX_CONTEXT_TOKEN_LIMIT)
        self.assertEqual(clamped.max_tool_calls_per_step, 1)


if __name__ == "__main__":
    unittest.main()
