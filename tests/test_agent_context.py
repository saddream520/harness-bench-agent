from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from hb_agent.agent import Agent
from hb_agent.context import (
    ContextPolicy,
    estimate_messages_tokens,
)
from hb_agent.llm import ContextOverflowError
from hb_agent.redact import Redactor
from hb_agent.tool_registry import BASE_TOOL_SCHEMAS
from hb_agent.trace import TraceWriter


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class _Toolbox:
    def __init__(self, cwd: Path, result: str = "工具执行成功") -> None:
        self.cwd = cwd
        self.written: set[Path] = set()
        self.deadline: float | None = None
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.result = result

    def set_deadline(self, deadline: float | None) -> None:
        self.deadline = deadline

    def tool_schemas(self) -> list[dict[str, Any]]:
        return BASE_TOOL_SCHEMAS

    def execute(self, name: str, arguments: dict[str, Any]) -> str:
        self.calls.append((name, arguments))
        return self.result


class _SequenceLLM:
    def __init__(self, actions: list[Any]) -> None:
        self.actions = list(actions)
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        **kwargs: Any,
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "messages": copy.deepcopy(messages),
                "tools": tools,
                **kwargs,
            }
        )
        action = self.actions[len(self.calls) - 1]
        if isinstance(action, BaseException):
            raise action
        return action


def _tool_call(
    name: str,
    arguments: dict[str, Any],
    call_id: str = "call_1",
) -> dict[str, Any]:
    return {
        "id": call_id,
        "type": "function",
        "function": {
            "name": name,
            "arguments": json.dumps(arguments, ensure_ascii=False),
        },
    }


class AgentContextTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cwd = Path(self.tmp.name).resolve()
        self.clock = _Clock()
        self.logs: list[str] = []
        self.trace_dir = self.cwd / "traces"
        self.trace_dir.mkdir()

    def _agent(
        self,
        llm: _SequenceLLM,
        toolbox: _Toolbox,
        policy: ContextPolicy | None = None,
    ) -> Agent:
        trace = TraceWriter(self.trace_dir, Redactor([]))
        self.addCleanup(trace.close)
        return Agent(
            prompt="测试上下文管理",
            llm=llm,  # type: ignore[arg-type]
            trace=trace,
            toolbox=toolbox,  # type: ignore[arg-type]
            max_steps=5,
            log=self.logs.append,
            time_budget=100,
            final_reserve=30,
            clock=self.clock,
            context_policy=policy,
        )

    def test_tool_calls_are_capped_per_step_without_breaking_protocol(self) -> None:
        calls = [
            _tool_call("list_dir", {}, f"call_{index}")
            for index in range(10)
        ]
        finish = {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                _tool_call(
                    "finish",
                    {"answer": "done", "outputs": []},
                    "call_finish",
                )
            ],
        }
        llm = _SequenceLLM(
            [
                {"role": "assistant", "content": "", "tool_calls": calls},
                finish,
            ]
        )
        toolbox = _Toolbox(self.cwd)
        result = self._agent(
            llm,
            toolbox,
            ContextPolicy(max_tool_calls_per_step=2),
        ).run()
        self.assertEqual(result["answer"], "done")
        self.assertEqual(len(toolbox.calls), 2)
        tool_messages = [
            message
            for message in llm.calls[1]["messages"]
            if message.get("role") == "tool"
        ]
        self.assertEqual(len(tool_messages), 10)
        self.assertEqual(
            sum("单轮最多执行 2 个工具调用" in item["content"] for item in tool_messages),
            8,
        )
        self.assertEqual(
            {item["tool_call_id"] for item in tool_messages},
            {f"call_{index}" for index in range(10)},
        )

    def test_context_overflow_compacts_history_and_retries(self) -> None:
        finish = {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                _tool_call(
                    "finish",
                    {"answer": "done", "outputs": []},
                    "call_finish",
                )
            ],
        }
        llm = _SequenceLLM(
            [
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [_tool_call("list_dir", {})],
                },
                ContextOverflowError("provider rejected: maximum context length"),
                finish,
            ]
        )
        toolbox = _Toolbox(self.cwd, result="长内容" * 10_000)
        result = self._agent(llm, toolbox).run()
        self.assertEqual(result["answer"], "done")
        self.assertEqual(len(llm.calls), 3)
        self.assertEqual(llm.calls[2]["max_attempts"], 1)
        tool_message = next(
            message
            for message in llm.calls[2]["messages"]
            if message.get("role") == "tool"
        )
        self.assertIn("上下文压缩", tool_message["content"])
        self.assertLess(len(tool_message["content"]), 10_000)
        self.assertTrue(any("上下文超限" in message for message in self.logs))

    def test_proactive_fit_compacts_before_next_model_call(self) -> None:
        finish = {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                _tool_call(
                    "finish",
                    {"answer": "done", "outputs": []},
                    "call_finish",
                )
            ],
        }
        llm = _SequenceLLM(
            [
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [_tool_call("list_dir", {})],
                },
                finish,
            ]
        )
        toolbox = _Toolbox(self.cwd, result="长内容" * 10_000)
        agent = self._agent(llm, toolbox, ContextPolicy(token_limit=1_000_000))
        baseline = estimate_messages_tokens(agent.messages)
        agent.context = ContextPolicy(token_limit=baseline + 20_000)
        result = agent.run()
        self.assertEqual(result["answer"], "done")
        self.assertEqual(len(llm.calls), 2)
        tool_message = next(
            message
            for message in llm.calls[1]["messages"]
            if message.get("role") == "tool"
        )
        self.assertIn("上下文压缩", tool_message["content"])
        self.assertTrue(any("[上下文]" in message for message in self.logs))


if __name__ == "__main__":
    unittest.main()
