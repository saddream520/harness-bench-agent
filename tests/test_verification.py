from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from hb_agent.agent import Agent
from hb_agent.crypto_verifier import CryptoProofVerifier
from hb_agent.loop_guard import LoopGuard
from hb_agent.redact import Redactor
from hb_agent.research_verifier import ResearchConflictVerifier
from hb_agent.tools import Toolbox
from hb_agent.tool_registry import BASE_TOOL_SCHEMAS
from hb_agent.trace import TraceWriter
from hb_agent.verification import (
    CompletionGate,
    EvidenceLedger,
    VerificationContext,
)


_FLAG_PROMPT = "已知 flag 前缀是 FRET{，密文 UIVG{GVHG}，请解密得到 flag。"
_CAESAR_PROMPT = "已知明文前缀 HELLO，密文 KHOOR ZRUOG，请解密。"
_SUBSTITUTION_PROMPT = "已知明文前缀 FRET，密文 UIVG GVHG，请解密。"


def _atbash_proof(*, heuristic_only: bool) -> dict[str, Any]:
    return {
        "kind": "atbash",
        "ciphertext": "UIVG{GVHG}",
        "candidate": "FRET{TEST}",
        "heuristic_only": heuristic_only,
        "constraint_evidence": {
            "known_prefixes": ["FRET{"],
            "known_plaintexts": [],
            "verified": True,
        },
    }


def _caesar_proof() -> dict[str, Any]:
    return {
        "kind": "caesar",
        "ciphertext": "KHOOR ZRUOG",
        "candidate": "HELLO WORLD",
        "shift": 3,
        "heuristic_only": False,
        "constraint_evidence": {
            "known_prefixes": ["HELLO"],
            "known_plaintexts": [],
            "verified": True,
        },
    }


def _substitution_proof(
    *,
    heuristic_only: bool = False,
    constraint_verified: bool = True,
) -> dict[str, Any]:
    constraints = ["FRET"] if constraint_verified else []
    return {
        "kind": "substitution",
        "ciphertext": "UIVG GVHG",
        "candidate": "FRET TEST",
        "mapping": {
            "U": "F",
            "I": "R",
            "V": "E",
            "G": "T",
            "H": "S",
        },
        "heuristic_only": heuristic_only,
        "constraint_evidence": {
            "known_prefixes": constraints,
            "known_plaintexts": [],
            "verified": constraint_verified,
        },
    }


def _run_python(payload: dict[str, Any]) -> str:
    return "exit_code=0\n[stdout]\n" + json.dumps(payload, ensure_ascii=False)


def _context(
    prompt: str,
    answer: str,
    payload: dict[str, Any] | None = None,
) -> VerificationContext:
    ledger = EvidenceLedger()
    if payload is not None:
        ledger.record(
            step=1,
            call_id="call_py",
            tool="run_python",
            arguments={"code": "print(json.dumps(proof))"},
            result=_run_python(payload),
            ok=True,
        )
    return VerificationContext(
        prompt=prompt,
        answer=answer,
        outputs=(),
        ledger=ledger,
    )


class CryptoProofVerifierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = CryptoProofVerifier()

    def test_valid_caesar_proof_must_name_a_prompt_constraint(self) -> None:
        payload = {"crypto_proof": _caesar_proof()}
        passed = self.verifier.verify(
            _context(_CAESAR_PROMPT, "HELLO WORLD", payload)
        )
        self.assertEqual(passed.status, "passed")

        prompt_without_constraint = "密文 KHOOR ZRUOG，请解密。"
        blocked = self.verifier.verify(
            _context(prompt_without_constraint, "HELLO WORLD", payload)
        )
        self.assertEqual(blocked.status, "blocked")
        self.assertTrue(
            any("没有出现在题目中" in error for error in blocked.details["errors"]),
            blocked,
        )

    def test_valid_substitution_proof_is_replayed(self) -> None:
        payload = {"crypto_proof": _substitution_proof()}
        result = self.verifier.verify(
            _context(_SUBSTITUTION_PROMPT, "FRET TEST", payload)
        )
        self.assertEqual(result.status, "passed", result)

    def test_unconstrained_substitution_proof_still_allows_partial(self) -> None:
        payload = {
            "crypto_proof": _substitution_proof(
                heuristic_only=True,
                constraint_verified=False,
            )
        }
        result = self.verifier.verify(
            _context(
                "密文 UIVG GVHG，请解密。",
                "只有启发式候选 FRET TEST，尚未验证（partial）。",
                payload,
            )
        )
        self.assertEqual(result.status, "partial", result)

    def test_flag_shape_does_not_certify_a_proof(self) -> None:
        prompt = "密文 UIVG{GVHG}，请解密得到 flag。"
        proof = _atbash_proof(heuristic_only=False)
        proof.pop("constraint_evidence")
        blocked = self.verifier.verify(
            _context(prompt, "FRET{TEST}", {"crypto_proof": proof})
        )
        self.assertEqual(blocked.status, "blocked")
        self.assertTrue(
            any("显式已知前缀" in error for error in blocked.details["errors"]),
            blocked,
        )

    def test_nested_proofs_from_candidate_lists_are_extracted(self) -> None:
        payload = {
            "method": "solver",
            "candidates": [
                {
                    "candidate": "FRET{TEST}",
                    "crypto_proof": _atbash_proof(heuristic_only=False),
                }
            ],
        }
        result = self.verifier.verify(
            _context(_FLAG_PROMPT, "FRET{TEST}", payload)
        )
        self.assertEqual(result.status, "passed")
        self.assertEqual(result.details["proofs"], 1)

    def test_heuristic_candidate_is_only_allowed_as_partial(self) -> None:
        payload = {
            "crypto_proof": _atbash_proof(heuristic_only=True)
        }
        exact = self.verifier.verify(
            _context(_FLAG_PROMPT, "FRET{TEST}", payload)
        )
        self.assertEqual(exact.status, "blocked")

        partial = self.verifier.verify(
            _context(
                _FLAG_PROMPT,
                "当前只有启发式候选 FRET{TEST}，尚未验证（partial）。",
                payload,
            )
        )
        self.assertEqual(partial.status, "partial")
        self.assertEqual(partial.details["heuristic_proofs"], 1)

    def test_flagged_answer_without_any_proof_is_blocked_even_if_partial(self) -> None:
        result = self.verifier.verify(
            _context(_FLAG_PROMPT, "候选是 FRET{TEST}，但当前未验证。")
        )
        self.assertEqual(result.status, "blocked")


class ResearchConflictVerifierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = ResearchConflictVerifier()
        self.payload = {
            "conflict": True,
            "conflicts": [
                {
                    "metric_label": "回答数量",
                    "sources": [{"values": [10]}, {"values": [12]}],
                }
            ],
        }

    def test_single_value_answer_is_blocked_when_research_reports_conflict(self) -> None:
        ledger = EvidenceLedger()
        ledger.record(
            step=1,
            call_id="call_research",
            tool="research",
            arguments={},
            result=json.dumps(self.payload, ensure_ascii=False),
        )
        context = VerificationContext(
            prompt="一共有多少条？",
            answer="10 条。",
            outputs=(),
            ledger=ledger,
        )
        self.assertTrue(self.verifier.applies(context))
        result = self.verifier.verify(context)
        self.assertEqual(result.status, "blocked")
        self.assertTrue(any("冲突" in reason for reason in result.reasons))

    def test_acknowledging_both_values_passes(self) -> None:
        ledger = EvidenceLedger()
        ledger.record(
            step=1,
            call_id="call_research",
            tool="research",
            arguments={},
            result=json.dumps(self.payload, ensure_ascii=False),
        )
        context = VerificationContext(
            prompt="一共有多少条？",
            answer="10 或 12 条，来源存在冲突，无法消解。",
            outputs=(),
            ledger=ledger,
        )
        self.assertEqual(self.verifier.verify(context).status, "passed")

    def test_english_sources_require_the_same_conflict_disclosure(self) -> None:
        ledger = EvidenceLedger()
        ledger.record(
            step=1,
            call_id="call_research_en",
            tool="research",
            arguments={},
            result=json.dumps(self.payload, ensure_ascii=False),
        )
        prompt = "How many questions did the author answer?"
        single = VerificationContext(
            prompt=prompt,
            answer="The source reports 10 answers.",
            outputs=(),
            ledger=ledger,
        )
        self.assertEqual(self.verifier.verify(single).status, "blocked")

        disclosed = VerificationContext(
            prompt=prompt,
            answer="Sources are in conflict: 10 versus 12 answers.",
            outputs=(),
            ledger=ledger,
        )
        self.assertEqual(self.verifier.verify(disclosed).status, "passed")


class LoopGuardTests(unittest.TestCase):
    def test_identical_calls_are_blocked_after_the_limit(self) -> None:
        guard = LoopGuard(max_identical_calls=2, max_stalled_steps=4)
        self.assertIsNone(guard.check_call("web_search", {"query": "x"}))
        self.assertIsNone(guard.check_call("web_search", {"query": "x"}))
        blocked = guard.check_call("web_search", {"query": "x"})
        self.assertIsNotNone(blocked)
        self.assertIn("相同调用", str(blocked))
        self.assertIsNone(guard.check_call("web_search", {"query": "y"}))

    def test_repeated_results_count_as_stalled_and_fresh_results_reset(self) -> None:
        guard = LoopGuard(max_stalled_steps=2)
        self.assertEqual(guard.note_step(["same"]), 0)
        self.assertEqual(guard.note_step(["same"]), 1)
        self.assertEqual(guard.note_step(["same"]), 2)
        self.assertTrue(guard.should_stop)
        self.assertEqual(guard.note_step(["new"]), 0)
        self.assertFalse(guard.should_stop)


class _Clock:
    def __call__(self) -> float:
        return 0.0


class _FakeToolbox:
    def __init__(self, cwd: Path, result: str) -> None:
        self.cwd = cwd
        self.written: set[Path] = set()
        self.result = result
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def set_deadline(self, _deadline: float | None) -> None:
        return None

    def tool_schemas(self) -> list[dict[str, Any]]:
        return BASE_TOOL_SCHEMAS

    def execute(self, name: str, arguments: dict[str, Any]) -> str:
        self.calls.append((name, arguments))
        return self.result


class _FakeLLM:
    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self.responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        **kwargs: Any,
    ) -> dict[str, Any]:
        index = len(self.calls)
        self.calls.append({"messages": messages, "tools": tools, **kwargs})
        return self.responses[index]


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


class AgentFinishGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cwd = Path(self.tmp.name).resolve()
        self.trace_dir = self.cwd / "traces"
        self.trace_dir.mkdir()

    def _agent(
        self,
        responses: list[dict[str, Any]],
        run_result: str,
        *,
        prompt: str = _FLAG_PROMPT,
        max_steps: int = 4,
        loop_guard: LoopGuard | None = None,
        stall_grace_steps: int | None = None,
        logs: list[str] | None = None,
    ) -> tuple[Agent, _FakeLLM]:
        trace = TraceWriter(self.trace_dir, Redactor([]))
        self.addCleanup(trace.close)
        llm = _FakeLLM(responses)
        log = logs.append if logs is not None else (lambda _message: None)
        agent = Agent(
            prompt=prompt,
            llm=llm,  # type: ignore[arg-type]
            trace=trace,
            toolbox=_FakeToolbox(self.cwd, run_result),  # type: ignore[arg-type]
            max_steps=max_steps,
            log=log,
            time_budget=30,
            final_reserve=5,
            clock=_Clock(),
            loop_guard=loop_guard,
            stall_grace_steps=stall_grace_steps,
        )
        return agent, llm

    def test_finish_is_rejected_until_model_returns_verified_proof(self) -> None:
        proof_payload = {"crypto_proof": _atbash_proof(heuristic_only=False)}
        responses = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "run_python",
                        {"code": "print(proof)"},
                        "call_py",
                    )
                ],
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {"answer": "FRET{TEST}", "outputs": []},
                        "call_finish",
                    )
                ],
            },
        ]
        agent, llm = self._agent(responses, _run_python(proof_payload))
        result = agent.run()
        self.assertEqual(result["answer"], "FRET{TEST}")
        self.assertEqual(len(llm.calls), 2)
        self.assertEqual(agent.ledger.records[0].tool, "run_python")

    def test_rejected_finish_is_fed_back_and_partial_is_accepted(self) -> None:
        responses = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {"answer": "FRET{TEST}", "outputs": []},
                        "call_finish_bad",
                    )
                ],
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {"answer": "无法验证，只能报告 partial。", "outputs": []},
                        "call_finish_good",
                    )
                ],
            },
        ]
        agent, llm = self._agent(responses, "unused")
        result = agent.run()
        self.assertIn("partial", result["answer"])
        self.assertEqual(len(llm.calls), 2)
        feedback = [
            message
            for message in llm.calls[1]["messages"]
            if message.get("role") == "tool"
            and message.get("tool_call_id") == "call_finish_bad"
        ]
        self.assertEqual(len(feedback), 1)
        self.assertIn("finish 未通过程序验收", feedback[0]["content"])

    def test_real_toolbox_output_is_replayed_by_the_gate(self) -> None:
        proof = {"crypto_proof": _caesar_proof()}
        code = "print(" + repr(json.dumps(proof, ensure_ascii=False)) + ")"
        responses = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call("run_python", {"code": code}, "call_py"),
                ],
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {"answer": "HELLO WORLD", "outputs": []},
                        "call_finish",
                    )
                ],
            },
        ]
        trace = TraceWriter(self.trace_dir, Redactor([]))
        self.addCleanup(trace.close)
        llm = _FakeLLM(responses)
        agent = Agent(
            prompt=_CAESAR_PROMPT,
            llm=llm,  # type: ignore[arg-type]
            trace=trace,
            toolbox=Toolbox(self.cwd),
            max_steps=4,
            log=lambda _message: None,
            time_budget=30,
            final_reserve=5,
        )
        result = agent.run()
        self.assertEqual(result["answer"], "HELLO WORLD")
        self.assertEqual(agent.ledger.records[0].tool, "run_python")
        self.assertTrue(agent.ledger.records[0].ok)

    def test_loop_guard_blocks_the_third_identical_call(self) -> None:
        responses = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "run_python",
                        {"code": "print('same')"},
                        "call_1",
                    )
                ],
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "run_python",
                        {"code": "print('same')"},
                        "call_2",
                    )
                ],
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "run_python",
                        {"code": "print('same')"},
                        "call_3",
                    )
                ],
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {"answer": "完成。", "outputs": []},
                        "call_finish",
                    )
                ],
            },
        ]
        agent, llm = self._agent(
            responses,
            "same output",
            prompt="请执行这个简单任务。",
        )
        result = agent.run()
        self.assertEqual(result["answer"], "完成。")
        executed = [
            name
            for name, _arguments in agent.toolbox.calls  # type: ignore[attr-defined]
            if name != "finish"
        ]
        self.assertEqual(executed, ["run_python", "run_python"])
        feedback = [
            message["content"]
            for message in llm.calls[3]["messages"]
            if message.get("role") == "tool"
            and message.get("tool_call_id") == "call_3"
        ]
        self.assertEqual(len(feedback), 1)
        self.assertIn("相同调用", feedback[0])

    def test_stalled_loop_gets_soft_grace_before_forced_finish(self) -> None:
        responses: list[dict[str, Any]] = []
        for index in range(3):
            responses.append(
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        _tool_call(
                            "run_python",
                            {"code": f"print({index})"},
                            f"call_{index}",
                        )
                    ],
                }
            )
        responses.append(
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {"answer": "完成。", "outputs": []},
                        "call_finish",
                    )
                ],
            }
        )
        logs: list[str] = []
        agent, llm = self._agent(
            responses,
            "same output",
            prompt="请执行这个简单任务。",
            max_steps=10,
            loop_guard=LoopGuard(max_stalled_steps=2),
            stall_grace_steps=2,
            logs=logs,
        )
        result = agent.run()
        self.assertEqual(result["answer"], "完成。")
        self.assertEqual(len(llm.calls), 4)
        last_tools = {
            schema.get("function", {}).get("name")
            for schema in llm.calls[3]["tools"]
        }
        self.assertIn("run_python", last_tools)
        self.assertTrue(any("进入软收尾缓冲" in line for line in logs))

    def test_stall_grace_window_is_bounded(self) -> None:
        responses: list[dict[str, Any]] = []
        for index in range(3):
            responses.append(
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        _tool_call(
                            "run_python",
                            {"code": f"print({index})"},
                            f"call_{index}",
                        )
                    ],
                }
            )
        responses.append(
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {"answer": "完成。", "outputs": []},
                        "call_finish",
                    )
                ],
            }
        )
        logs: list[str] = []
        agent, llm = self._agent(
            responses,
            "same output",
            prompt="请执行这个简单任务。",
            max_steps=10,
            loop_guard=LoopGuard(max_stalled_steps=1),
            stall_grace_steps=1,
            logs=logs,
        )
        result = agent.run()
        self.assertEqual(result["answer"], "完成。")
        self.assertEqual(len(llm.calls), 4)
        last_tools = {
            schema.get("function", {}).get("name")
            for schema in llm.calls[3]["tools"]
        }
        self.assertEqual(last_tools, {"finish"})
        self.assertTrue(any("进入软收尾缓冲" in line for line in logs))

    def test_forced_finish_gets_one_repair_round_after_gate_rejection(
        self,
    ) -> None:
        responses = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [_tool_call("list_dir", {}, "call_init")],
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {"answer": "FRET{TEST}", "outputs": []},
                        "call_bad_finish",
                    )
                ],
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {"answer": "无法验证，只能报告 partial。", "outputs": []},
                        "call_good_finish",
                    )
                ],
            },
        ]
        agent, llm = self._agent(
            responses,
            "unused",
            prompt=_FLAG_PROMPT,
            max_steps=1,
        )
        result = agent.run()
        self.assertIn("partial", result["answer"])
        self.assertEqual(len(llm.calls), 3)
        for call in llm.calls[1:]:
            self.assertEqual(
                {
                    schema.get("function", {}).get("name")
                    for schema in call["tools"]
                },
                {"finish"},
            )
        repair_messages = llm.calls[2]["messages"]
        self.assertTrue(
            any(
                message.get("role") == "tool"
                and "finish 未通过程序验收" in str(message.get("content", ""))
                for message in repair_messages
            )
        )
        self.assertTrue(
            any(
                message.get("role") == "user"
                and "收尾修复" in str(message.get("content", ""))
                for message in repair_messages
            )
        )

    def test_fallback_preserves_last_rejected_finish_candidate(self) -> None:
        responses = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [_tool_call("list_dir", {}, "call_init")],
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {"answer": "FRET{FIRST}", "outputs": []},
                        "call_first_bad",
                    )
                ],
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {"answer": "FRET{SECOND}", "outputs": []},
                        "call_second_bad",
                    )
                ],
            },
        ]
        logs: list[str] = []
        agent, llm = self._agent(
            responses,
            "unused",
            prompt=_FLAG_PROMPT,
            max_steps=1,
            logs=logs,
        )
        result = agent.run()
        self.assertIn("partial", result["answer"])
        self.assertIn("FRET{SECOND}", result["answer"])
        self.assertNotIn("FRET{FIRST}", result["answer"])
        self.assertTrue(any("保留最后未验证候选" in line for line in logs))
        self.assertFalse(any("验收 crypto_proof=passed" in line for line in logs))


class CompletionGateTest(unittest.TestCase):
    def test_default_gate_wires_both_domain_verifiers(self) -> None:
        self.assertEqual(
            CompletionGate().registry.names(),
            ("crypto_proof", "research_evidence"),
        )


if __name__ == "__main__":
    unittest.main()
