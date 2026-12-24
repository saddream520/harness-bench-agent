from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from hb_agent.agent import Agent
from hb_agent.redact import Redactor
from hb_agent.tool_registry import BASE_TOOL_SCHEMAS
from hb_agent.trace import TraceWriter


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class _FakeToolbox:
    def __init__(self, cwd: Path) -> None:
        self.cwd = cwd
        self.written: set[Path] = set()
        self.deadline: float | None = None
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def set_deadline(self, deadline: float | None) -> None:
        self.deadline = deadline

    def tool_schemas(self) -> list[dict[str, Any]]:
        return BASE_TOOL_SCHEMAS

    def execute(self, name: str, arguments: dict[str, Any]) -> str:
        self.calls.append((name, arguments))
        return "工具执行成功"


class _FakeLLM:
    def __init__(
        self,
        clock: _Clock,
        responses: list[dict[str, Any]],
        advance_on_first: float = 0.0,
    ) -> None:
        self.clock = clock
        self.responses = list(responses)
        self.advance_on_first = advance_on_first
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        **kwargs: Any,
    ) -> dict[str, Any]:
        index = len(self.calls)
        self.calls.append({"messages": messages, "tools": tools, **kwargs})
        if index == 0 and self.advance_on_first:
            self.clock.now += self.advance_on_first
        return self.responses[index]


def _tool_call(name: str, arguments: dict[str, Any], call_id: str = "call_1") -> dict[str, Any]:
    return {
        "id": call_id,
        "type": "function",
        "function": {
            "name": name,
            "arguments": json.dumps(arguments, ensure_ascii=False),
        },
    }


class AgentTimeBudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cwd = Path(self.tmp.name).resolve()
        self.clock = _Clock()
        self.toolbox = _FakeToolbox(self.cwd)
        self.trace_dir = self.cwd / "traces"
        self.trace_dir.mkdir()

    def _trace(self) -> TraceWriter:
        trace = TraceWriter(self.trace_dir, Redactor([]))
        self.addCleanup(trace.close)
        return trace

    def test_final_reserve_forces_time_aware_finish(self) -> None:
        responses = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [_tool_call("list_dir", {})],
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {"answer": "time-aware", "outputs": []},
                        "call_finish",
                    )
                ],
            },
        ]
        llm = _FakeLLM(self.clock, responses, advance_on_first=7.1)
        agent = Agent(
            prompt="测试时间预算",
            llm=llm,  # type: ignore[arg-type]
            trace=self._trace(),
            toolbox=self.toolbox,  # type: ignore[arg-type]
            max_steps=10,
            log=lambda _message: None,
            time_budget=10,
            final_reserve=3,
            clock=self.clock,
        )
        result = agent.run()
        self.assertEqual(result["answer"], "time-aware")
        self.assertEqual(self.toolbox.deadline, 7.0)
        self.assertEqual(len(self.toolbox.calls), 1)
        self.assertEqual(len(llm.calls), 2)
        self.assertEqual(llm.calls[0]["deadline"], 7.0)
        self.assertEqual(llm.calls[1]["max_attempts"], 1)
        self.assertAlmostEqual(llm.calls[1]["deadline"], 9.5)
        self.assertAlmostEqual(llm.calls[1]["timeout"], 1.9)
        self.assertEqual(
            {
                schema.get("function", {}).get("name")
                for schema in llm.calls[1]["tools"]
            },
            {"finish"},
        )

    def test_unregistered_tool_is_not_executed(self) -> None:
        responses = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [_tool_call("not_a_real_tool", {})],
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {"answer": "已拒绝未知工具", "outputs": []},
                        "call_finish",
                    )
                ],
            },
        ]
        llm = _FakeLLM(self.clock, responses)
        agent = Agent(
            prompt="测试未知工具",
            llm=llm,  # type: ignore[arg-type]
            trace=self._trace(),
            toolbox=self.toolbox,  # type: ignore[arg-type]
            max_steps=10,
            log=lambda _message: None,
            time_budget=10,
            final_reserve=3,
            clock=self.clock,
        )
        result = agent.run()
        self.assertEqual(result["answer"], "已拒绝未知工具")
        self.assertEqual(self.toolbox.calls, [])
        review_messages = [
            message
            for message in llm.calls[1]["messages"]
            if message.get("role") == "tool"
        ]
        self.assertTrue(
            any("未知工具" in message["content"] for message in review_messages)
        )

    def test_forced_finish_accepts_structured_text_with_ignored_tool_call(
        self,
    ) -> None:
        final_text = json.dumps(
            {"answer": "结构化收尾", "outputs": []},
            ensure_ascii=False,
        )
        responses = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [_tool_call("list_dir", {})],
            },
            {
                "role": "assistant",
                "content": final_text,
                "tool_calls": [
                    _tool_call(
                        "web_search",
                        {"query": "ignored"},
                        "call_ignored",
                    )
                ],
            },
        ]
        llm = _FakeLLM(self.clock, responses, advance_on_first=7.1)
        agent = Agent(
            prompt="测试强制收尾文字兜底",
            llm=llm,  # type: ignore[arg-type]
            trace=self._trace(),
            toolbox=self.toolbox,  # type: ignore[arg-type]
            max_steps=10,
            log=lambda _message: None,
            time_budget=10,
            final_reserve=3,
            clock=self.clock,
        )
        result = agent.run()
        self.assertEqual(result["answer"], "结构化收尾")
        self.assertEqual(len(llm.calls), 2)
        self.assertEqual(
            {
                schema.get("function", {}).get("name")
                for schema in llm.calls[1]["tools"]
            },
            {"finish"},
        )
        self.assertEqual(
            [name for name, _ in self.toolbox.calls],
            ["list_dir"],
        )

    def test_forced_finish_accepts_plain_text_with_ignored_tool_call(self) -> None:
        responses = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [_tool_call("list_dir", {})],
            },
            {
                "role": "assistant",
                "content": "收尾阶段的纯文字回答",
                "tool_calls": [
                    _tool_call(
                        "web_search",
                        {"query": "ignored"},
                        "call_ignored",
                    )
                ],
            },
        ]
        llm = _FakeLLM(self.clock, responses, advance_on_first=7.1)
        agent = Agent(
            prompt="测试强制收尾纯文本兜底",
            llm=llm,  # type: ignore[arg-type]
            trace=self._trace(),
            toolbox=self.toolbox,  # type: ignore[arg-type]
            max_steps=10,
            log=lambda _message: None,
            time_budget=10,
            final_reserve=3,
            clock=self.clock,
        )
        result = agent.run()
        self.assertEqual(result["answer"], "收尾阶段的纯文字回答")
        self.assertEqual(
            [name for name, _ in self.toolbox.calls],
            ["list_dir"],
        )

    def test_expired_budget_returns_fallback_without_tool_or_llm(self) -> None:
        agent = Agent(
            prompt="测试时间耗尽",
            llm=_FakeLLM(self.clock, []),  # type: ignore[arg-type]
            trace=self._trace(),
            toolbox=self.toolbox,  # type: ignore[arg-type]
            max_steps=10,
            log=lambda _message: None,
            time_budget=10,
            final_reserve=3,
            clock=self.clock,
        )
        self.clock.now = 10.5
        result = agent.run()
        self.assertIn("任务未能在时间或步数限制内完成收尾", result["answer"])
        self.assertEqual(self.toolbox.calls, [])

    def test_expired_crypto_budget_returns_partial_without_false_gate_pass(
        self,
    ) -> None:
        logs: list[str] = []
        agent = Agent(
            prompt="破译密码: 7D58535F4B525841494D494F7B54455246",
            llm=_FakeLLM(self.clock, []),  # type: ignore[arg-type]
            trace=self._trace(),
            toolbox=self.toolbox,  # type: ignore[arg-type]
            max_steps=10,
            log=logs.append,
            time_budget=10,
            final_reserve=3,
            clock=self.clock,
        )
        self.clock.now = 10.5
        result = agent.run()
        self.assertIn("任务未能在时间或步数限制内完成收尾", result["answer"])
        self.assertIn("partial", result["answer"])
        self.assertFalse(
            any("验收 crypto_proof=passed" in line for line in logs)
        )
        self.assertTrue(any("未获得可交付回答" in line for line in logs))

    def test_time_budget_defaults_can_be_tightened_by_environment(self) -> None:
        with patch.dict(
            os.environ,
            {"HB_TIME_BUDGET": "90", "HB_FINAL_RESERVE": "20"},
        ):
            agent = Agent(
                prompt="测试环境变量",
                llm=_FakeLLM(self.clock, []),  # type: ignore[arg-type]
                trace=self._trace(),
                toolbox=self.toolbox,  # type: ignore[arg-type]
                max_steps=1,
                clock=self.clock,
            )
        self.assertEqual(agent.time_budget, 90.0)
        self.assertEqual(agent.final_reserve, 20.0)
        self.assertEqual(agent.final_deadline, 70.0)

    def test_general_profile_defaults_to_900_seconds_and_60_reserve(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            for name in ("HB_TIME_BUDGET", "HB_FINAL_RESERVE"):
                os.environ.pop(name, None)
            os.environ["HB_TIME_PROFILE"] = "general"
            agent = Agent(
                prompt="测试通用 profile",
                llm=_FakeLLM(self.clock, []),  # type: ignore[arg-type]
                trace=self._trace(),
                toolbox=self.toolbox,  # type: ignore[arg-type]
                max_steps=1,
                clock=self.clock,
            )
        self.assertEqual(agent.time_profile, "general")
        self.assertEqual(agent.time_policy.profile, "general")
        self.assertEqual(agent.time_budget, 900.0)
        self.assertEqual(agent.final_reserve, 60.0)
        self.assertEqual(agent.deadline, 900.0)
        self.assertEqual(agent.final_deadline, 840.0)


class AgentCommitmentReviewTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cwd = Path(self.tmp.name).resolve()
        self.clock = _Clock()
        self.toolbox = _FakeToolbox(self.cwd)
        self.trace_dir = self.cwd / "traces"
        self.trace_dir.mkdir()
        self.logs: list[str] = []

    def _trace(self) -> TraceWriter:
        trace = TraceWriter(self.trace_dir, Redactor([]))
        self.addCleanup(trace.close)
        return trace

    def _agent(self, llm: _FakeLLM, **kwargs: Any) -> Agent:
        options: dict[str, Any] = {
            "time_budget": 60,
            "final_reserve": 10,
        }
        options.update(kwargs)
        return Agent(
            prompt="测试结论承诺",
            llm=llm,  # type: ignore[arg-type]
            trace=self._trace(),
            toolbox=self.toolbox,  # type: ignore[arg-type]
            max_steps=10,
            log=self.logs.append,
            clock=self.clock,
            **options,
        )

    @staticmethod
    def _hedged_finish() -> dict[str, Any]:
        return {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                _tool_call(
                    "finish",
                    {
                        "answer": "未能确证。现有资料只提到一名大一在校生。",
                        "outputs": [],
                    },
                    "call_finish",
                )
            ],
        }

    def test_hedged_finish_is_reviewed_and_committed(self) -> None:
        review = {
            "role": "assistant",
            "content": json.dumps(
                {
                    "decision": "commit",
                    "answer": "本科（学士阶段）。依据：现有资料中的直接线索。",
                    "reason": "已有最佳候选。",
                },
                ensure_ascii=False,
            ),
        }
        llm = _FakeLLM(self.clock, [self._hedged_finish(), review])
        result = self._agent(llm).run()
        self.assertEqual(
            result["answer"],
            "本科（学士阶段）。依据：现有资料中的直接线索。",
        )
        self.assertEqual(len(llm.calls), 2)
        self.assertEqual(llm.calls[1]["tools"], [])
        self.assertEqual(llm.calls[1]["max_attempts"], 1)
        self.assertIn(
            "证据仲裁与结论承诺审查",
            llm.calls[1]["messages"][-1]["content"],
        )
        self.assertTrue(any("证据仲裁" in message for message in self.logs))

    def test_non_hedged_finish_skips_review(self) -> None:
        finish = {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                _tool_call(
                    "finish",
                    {"answer": "本科（学士阶段）。", "outputs": []},
                    "call_finish",
                )
            ],
        }
        llm = _FakeLLM(self.clock, [finish])
        result = self._agent(llm).run()
        self.assertEqual(result["answer"], "本科（学士阶段）。")
        self.assertEqual(len(llm.calls), 1)

    def test_review_abstain_or_invalid_keeps_draft(self) -> None:
        for review_content in (
            '{"decision":"abstain","answer":"","reason":"无候选"}',
            "not json",
        ):
            with self.subTest(review_content=review_content):
                llm = _FakeLLM(
                    self.clock,
                    [
                        self._hedged_finish(),
                        {"role": "assistant", "content": review_content},
                    ],
                )
                result = self._agent(llm).run()
                self.assertEqual(
                    result["answer"],
                    "未能确证。现有资料只提到一名大一在校生。",
                )
                self.assertEqual(len(llm.calls), 2)

    def test_review_is_skipped_when_time_is_low(self) -> None:
        llm = _FakeLLM(
            self.clock,
            [self._hedged_finish()],
            advance_on_first=7.1,
        )
        result = self._agent(
            llm,
            time_budget=10,
            final_reserve=3,
        ).run()
        self.assertEqual(
            result["answer"],
            "未能确证。现有资料只提到一名大一在校生。",
        )
        self.assertEqual(len(llm.calls), 1)

    def test_review_can_be_disabled_by_environment(self) -> None:
        llm = _FakeLLM(self.clock, [self._hedged_finish()])
        with patch.dict(os.environ, {"HB_COMMITMENT_REVIEW": "0"}):
            result = self._agent(llm).run()
        self.assertEqual(
            result["answer"],
            "未能确证。现有资料只提到一名大一在校生。",
        )
        self.assertEqual(len(llm.calls), 1)

    def test_stall_grace_steps_can_be_set_by_environment(self) -> None:
        llm = _FakeLLM(self.clock, [])
        with patch.dict(os.environ, {"HB_STALL_GRACE_STEPS": "3"}):
            agent = Agent(
                prompt="测试软收尾缓冲",
                llm=llm,  # type: ignore[arg-type]
                trace=self._trace(),
                toolbox=self.toolbox,  # type: ignore[arg-type]
                max_steps=1,
                time_budget=30,
                final_reserve=5,
                clock=self.clock,
            )
        self.assertEqual(agent.stall_grace_steps, 3)


if __name__ == "__main__":
    unittest.main()
