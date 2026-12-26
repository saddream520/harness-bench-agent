from __future__ import annotations

import copy
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from hb_agent.agent import Agent
from hb_agent.redact import Redactor
from hb_agent.skills import LOAD_SKILL_SCHEMA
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


class _SkillToolbox(_FakeToolbox):
    def tool_schemas(self) -> list[dict[str, Any]]:
        return [*BASE_TOOL_SCHEMAS, LOAD_SKILL_SCHEMA]

    def execute(self, name: str, arguments: dict[str, Any]) -> str:
        self.calls.append((name, arguments))
        if name == "load_skill":
            return json.dumps(
                {
                    "name": arguments.get("name"),
                    "description": "test skill",
                    "permissions_enforced": False,
                    "body": "demo body",
                },
                ensure_ascii=False,
            )
        return "工具执行成功"


class _FakeLLM:
    def __init__(
        self,
        clock: _Clock,
        responses: list[dict[str, Any]],
        advance_on_first: float = 0.0,
        advance_by_call: dict[int, float] | None = None,
    ) -> None:
        self.clock = clock
        self.responses = list(responses)
        self.advance_on_first = advance_on_first
        self.advance_by_call = dict(advance_by_call or {})
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        **kwargs: Any,
    ) -> dict[str, Any]:
        index = len(self.calls)
        self.calls.append(
            {
                "messages": copy.deepcopy(messages),
                "tools": copy.deepcopy(tools),
                **kwargs,
            }
        )
        if index == 0 and self.advance_on_first:
            self.clock.now += self.advance_on_first
        if index in self.advance_by_call:
            self.clock.now += self.advance_by_call[index]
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

    def test_submission_point_is_advisory_and_agent_chooses_finish(self) -> None:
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
        logs: list[str] = []
        agent = Agent(
            prompt="测试时间预算",
            llm=llm,  # type: ignore[arg-type]
            trace=self._trace(),
            toolbox=self.toolbox,  # type: ignore[arg-type]
            max_steps=10,
            log=logs.append,
            time_budget=10,
            final_reserve=3,
            clock=self.clock,
        )
        result = agent.run()
        self.assertEqual(result["answer"], "time-aware")
        initial_user = llm.calls[0]["messages"][1]["content"]
        self.assertIn("【运行时·时间状态】", initial_user)
        self.assertIn("总预算 10 秒", initial_user)
        self.assertIn("建议提交时刻设在硬截止前约 3 秒", initial_user)
        self.assertIn("硬截止还剩约 10.0 秒", initial_user)
        # The submission point is advisory. Normal tools and model calls may
        # continue past it, but must stop before the final safety-net window.
        self.assertEqual(self.toolbox.deadline, 7.5)
        self.assertEqual(len(self.toolbox.calls), 1)
        self.assertEqual(len(llm.calls), 2)
        self.assertEqual(llm.calls[0]["deadline"], 7.5)
        self.assertEqual(llm.calls[1]["max_attempts"], 3)
        self.assertAlmostEqual(llm.calls[1]["deadline"], 7.5)
        self.assertIsNone(llm.calls[1]["timeout"])
        self.assertGreater(
            len(llm.calls[1]["tools"]),
            1,
        )
        status_messages = [
            message["content"]
            for message in llm.calls[1]["messages"]
            if message.get("role") == "user"
            and message.get("content", "").startswith("【运行时·时间状态】")
        ]
        self.assertTrue(status_messages)
        self.assertIn("已到建议提交时刻", status_messages[-1])
        self.assertIn("硬截止还剩约 2.9 秒", status_messages[-1])
        self.assertIn("不会仅因为到了这个建议时刻就强制收尾", status_messages[-1])
        refreshed_task = llm.calls[1]["messages"][1]["content"]
        self.assertNotIn("【运行时·时间状态】", refreshed_task)
        self.assertIn("任务：", refreshed_task)
        self.assertFalse(any("最后安全兜底" in line for line in logs))

    def test_refresh_removes_initial_status_from_multimodal_task(self) -> None:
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
                        {"answer": "multimodal-time-aware", "outputs": []},
                        "call_finish",
                    )
                ],
            },
        ]
        llm = _FakeLLM(self.clock, responses, advance_on_first=7.1)
        image_part = {
            "type": "image_url",
            "image_url": {"url": "data:image/png;base64,AA=="},
        }

        def to_multimodal(text: str, log: object = None) -> list[dict[str, Any]]:
            return [{"type": "text", "text": text}, dict(image_part)]

        with patch(
            "hb_agent.agent.build_initial_content",
            side_effect=to_multimodal,
        ):
            agent = Agent(
                prompt="测试带图片任务的时间状态刷新",
                llm=llm,  # type: ignore[arg-type]
                trace=self._trace(),
                toolbox=self.toolbox,  # type: ignore[arg-type]
                max_steps=10,
                time_budget=10,
                final_reserve=3,
                clock=self.clock,
            )
        agent.run()

        initial_parts = llm.calls[0]["messages"][1]["content"]
        self.assertIn("【运行时·时间状态】", initial_parts[0]["text"])
        refreshed_parts = llm.calls[1]["messages"][1]["content"]
        self.assertNotIn("【运行时·时间状态】", refreshed_parts[0]["text"])
        self.assertIn("任务：", refreshed_parts[0]["text"])
        self.assertEqual(refreshed_parts[1], image_part)
        last_user = llm.calls[1]["messages"][-1]
        self.assertEqual(last_user["role"], "user")
        self.assertTrue(last_user["content"].startswith("【运行时·时间状态】"))

    def test_tool_remains_available_briefly_after_submission_point(self) -> None:
        responses = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [_tool_call("list_dir", {})],
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [_tool_call("read_file", {"path": "notes.txt"})],
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {"answer": "完成额外验证后主动提交", "outputs": []},
                        "call_finish",
                    )
                ],
            },
        ]
        llm = _FakeLLM(self.clock, responses, advance_by_call={0: 7.1})
        logs: list[str] = []
        agent = Agent(
            prompt="测试建议提交时刻后的自主判断",
            llm=llm,  # type: ignore[arg-type]
            trace=self._trace(),
            toolbox=self.toolbox,  # type: ignore[arg-type]
            max_steps=10,
            log=logs.append,
            time_budget=10,
            final_reserve=3,
            clock=self.clock,
        )

        result = agent.run()

        self.assertEqual(result["answer"], "完成额外验证后主动提交")
        self.assertEqual(
            [name for name, _ in self.toolbox.calls],
            ["list_dir", "read_file"],
        )
        self.assertEqual(len(llm.calls), 3)
        self.assertGreater(
            len(llm.calls[1]["tools"]),
            1,
        )
        self.assertIsNone(llm.calls[1]["timeout"])
        self.assertFalse(any("最后安全兜底" in line for line in logs))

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

    def test_step_limit_forces_finish_with_step_reason_not_time(self) -> None:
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
                        {"answer": "步数收尾", "outputs": [], "status": "partial"},
                        "call_finish",
                    )
                ],
            },
        ]
        llm = _FakeLLM(self.clock, responses)
        logs: list[str] = []
        agent = Agent(
            prompt="测试步数耗尽收尾",
            llm=llm,  # type: ignore[arg-type]
            trace=self._trace(),
            toolbox=self.toolbox,  # type: ignore[arg-type]
            max_steps=1,
            log=logs.append,
            time_budget=10,
            final_reserve=3,
            clock=self.clock,
        )

        result = agent.run()

        self.assertEqual(result["answer"], "步数收尾")
        self.assertEqual(len(llm.calls), 2)
        self.assertTrue(any("已达到最大步数（1 步）" in line for line in logs))
        self.assertFalse(any("时间预算接近上限" in line for line in logs))
        user_messages = [
            message.get("content", "")
            for message in llm.calls[1]["messages"]
            if message.get("role") == "user"
        ]
        self.assertTrue(any("步数预算已用尽" in text for text in user_messages))
        self.assertFalse(any("时间预算即将耗尽" in text for text in user_messages))

    def test_time_safety_net_accepts_structured_text_with_ignored_tool_call(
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
        llm = _FakeLLM(
            self.clock,
            responses,
            advance_by_call={0: 7.1, 1: 0.6},
        )
        logs: list[str] = []
        agent = Agent(
            prompt="测试强制收尾文字兜底",
            llm=llm,  # type: ignore[arg-type]
            trace=self._trace(),
            toolbox=self.toolbox,  # type: ignore[arg-type]
            max_steps=10,
            log=logs.append,
            time_budget=10,
            final_reserve=3,
            clock=self.clock,
        )
        result = agent.run()
        self.assertEqual(result["answer"], "结构化收尾")
        self.assertEqual(len(llm.calls), 3)
        self.assertGreater(
            len(llm.calls[1]["tools"]),
            1,
        )
        self.assertIn("安全兜底窗口", "\n".join(logs))
        self.assertTrue(
            any(
                "最后安全兜底" in message.get("content", "")
                for message in llm.calls[2]["messages"]
                if message.get("role") == "user"
            )
        )
        self.assertEqual(
            {
                schema.get("function", {}).get("name")
                for schema in llm.calls[2]["tools"]
            },
            {"finish"},
        )
        self.assertEqual(
            [name for name, _ in self.toolbox.calls],
            ["list_dir"],
        )

    def test_time_safety_net_accepts_plain_text_with_ignored_tool_call(self) -> None:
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
        llm = _FakeLLM(
            self.clock,
            responses,
            advance_by_call={0: 7.1, 1: 0.6},
        )
        logs: list[str] = []
        agent = Agent(
            prompt="测试强制收尾纯文本兜底",
            llm=llm,  # type: ignore[arg-type]
            trace=self._trace(),
            toolbox=self.toolbox,  # type: ignore[arg-type]
            max_steps=10,
            log=logs.append,
            time_budget=10,
            final_reserve=3,
            clock=self.clock,
        )
        result = agent.run()
        self.assertEqual(result["answer"], "收尾阶段的纯文字回答")
        self.assertEqual(len(llm.calls), 3)
        self.assertIn("安全兜底窗口", "\n".join(logs))
        self.assertEqual(
            {
                schema.get("function", {}).get("name")
                for schema in llm.calls[2]["tools"]
            },
            {"finish"},
        )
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

    def test_cryptanalysis_prompt_gets_extended_budget_at_startup(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            agent = Agent(
                prompt="已知密文 KHOOR ZRUOG，请解密得到明文。",
                llm=_FakeLLM(self.clock, []),  # type: ignore[arg-type]
                trace=self._trace(),
                toolbox=self.toolbox,  # type: ignore[arg-type]
                max_steps=1,
                clock=self.clock,
            )
        self.assertEqual(agent.time_profile, "benchmark")
        self.assertEqual(agent.time_budget, 570.0)
        self.assertEqual(agent.final_reserve, 45.0)
        self.assertEqual(agent.deadline, 570.0)
        self.assertEqual(agent.final_deadline, 525.0)
        self.assertEqual(self.toolbox.deadline, 565.0)

    def test_web_prompt_keeps_the_fast_benchmark_budget(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            agent = Agent(
                prompt="请检索关于数据库加密和密钥管理的公开资料并整理来源。",
                llm=_FakeLLM(self.clock, []),  # type: ignore[arg-type]
                trace=self._trace(),
                toolbox=self.toolbox,  # type: ignore[arg-type]
                max_steps=1,
                clock=self.clock,
            )
        self.assertEqual(agent.time_budget, 165.0)
        self.assertEqual(agent.final_reserve, 30.0)

    def test_explicit_budget_wins_over_cryptanalysis_prompt_extension(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            agent = Agent(
                prompt="已知密文 KHOOR ZRUOG，请解密。",
                llm=_FakeLLM(self.clock, []),  # type: ignore[arg-type]
                trace=self._trace(),
                toolbox=self.toolbox,  # type: ignore[arg-type]
                max_steps=1,
                time_budget=80,
                final_reserve=15,
                clock=self.clock,
            )
        self.assertEqual(agent.time_budget, 80.0)
        self.assertEqual(agent.final_reserve, 15.0)
        self.assertEqual(agent.final_deadline, 65.0)

    def test_cryptanalysis_skill_load_extends_budget_and_returns_time_metadata(
        self,
    ) -> None:
        responses = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "load_skill",
                        {"name": "cryptanalysis"},
                        "call_load",
                    )
                ],
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {"answer": "技能已加载", "outputs": []},
                        "call_finish",
                    )
                ],
            },
        ]
        llm = _FakeLLM(self.clock, responses)
        toolbox = _SkillToolbox(self.cwd)
        logs: list[str] = []
        with patch.dict(os.environ, {}, clear=True):
            agent = Agent(
                prompt="解决一个需要本地技能的普通任务。",
                llm=llm,  # type: ignore[arg-type]
                trace=self._trace(),
                toolbox=toolbox,  # type: ignore[arg-type]
                max_steps=5,
                log=logs.append,
                clock=self.clock,
            )
            self.assertEqual(agent.time_budget, 165.0)
            agent.run()
        self.assertEqual(agent.time_budget, 570.0)
        self.assertEqual(agent.final_reserve, 45.0)
        self.assertEqual(agent.final_deadline, 525.0)
        self.assertEqual(toolbox.deadline, 565.0)
        self.assertTrue(any("[time] 加载技能 cryptanalysis" in line for line in logs))
        tool_messages = [
            message
            for message in llm.calls[1]["messages"]
            if message.get("role") == "tool"
        ]
        self.assertEqual(len(tool_messages), 1)
        payload = json.loads(tool_messages[0]["content"])
        self.assertEqual(payload["name"], "cryptanalysis")
        self.assertEqual(payload["runtime_time"]["profile"], "benchmark")
        self.assertEqual(payload["runtime_time"]["budget_seconds"], 570.0)
        self.assertEqual(payload["runtime_time"]["final_reserve_seconds"], 45.0)
        self.assertEqual(payload["runtime_time"]["remaining_seconds"], 570.0)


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

    @staticmethod
    def _hedged_partial_finish() -> dict[str, Any]:
        return {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                _tool_call(
                    "finish",
                    {
                        "answer": "未能确证。现有资料只提到一名大一在校生。",
                        "outputs": [],
                        "status": "partial",
                    },
                    "call_finish_partial",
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

    def test_explicit_partial_finish_is_not_rewritten_by_commitment_review(self) -> None:
        review = {
            "role": "assistant",
            "content": json.dumps(
                {
                    "decision": "commit",
                    "answer": "这是没有证据的确定结论。",
                    "reason": "test",
                },
                ensure_ascii=False,
            ),
        }
        llm = _FakeLLM(self.clock, [self._hedged_partial_finish(), review])
        agent = self._agent(llm)
        result = agent.run()
        self.assertEqual(
            result["answer"],
            "未能确证。现有资料只提到一名大一在校生。",
        )
        self.assertEqual(len(llm.calls), 1)
        self.assertNotIn("没有证据的确定结论", result["answer"])
        self.assertEqual(agent._captured.get("status"), "partial")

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
