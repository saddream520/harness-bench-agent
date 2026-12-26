from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from hb_agent.agent import Agent
from hb_agent.crypto_verifier import CryptoProofVerifier
from hb_agent.loop_guard import LoopGuard
from hb_agent.output_verifier import OutputVerifier, required_output_paths
from hb_agent.redact import Redactor
from hb_agent.research_verifier import ResearchConflictVerifier
from hb_agent.tools import Toolbox
from hb_agent.tool_registry import BASE_TOOL_SCHEMAS
from hb_agent.trace import TraceWriter
from hb_agent.verification import (
    CompletionGate,
    EvidenceLedger,
    VerificationContext,
    VerifierRegistry,
    is_partial_answer,
    normalize_finish_status,
)


_FLAG_PROMPT = "已知 flag 前缀是 FRET{，密文 UIVG{GVHG}，请解密得到 flag。"
_FULL_FLAG_PROMPT = "已知完整明文是 FRET{TEST}，密文 UIVG{GVHG}，请解密得到 flag。"
_CAESAR_PROMPT = "已知明文前缀 HELLO，密文 KHOOR ZRUOG，请解密。"
_SUBSTITUTION_PROMPT = "已知明文前缀 FRET，密文 UIVG GVHG，请解密。"


def _atbash_proof(
    *,
    heuristic_only: bool,
    constraint_verified: bool = True,
) -> dict[str, Any]:
    constraints = ["FRET{"] if constraint_verified else []
    return {
        "kind": "atbash",
        "ciphertext": "UIVG{GVHG}",
        "candidate": "FRET{TEST}",
        "schema_version": 3,
        "heuristic_only": heuristic_only,
        "constraint_evidence": {
            "known_prefixes": constraints,
            "known_plaintexts": [],
            "constraints_supplied": bool(constraints),
            "crib_source": "prompt" if constraint_verified else "none",
            "verified": constraint_verified,
        },
    }


def _caesar_proof(*, constraint_verified: bool = True) -> dict[str, Any]:
    constraints = ["HELLO"] if constraint_verified else []
    return {
        "kind": "caesar",
        "ciphertext": "KHOOR ZRUOG",
        "candidate": "HELLO WORLD",
        "shift": 3,
        "schema_version": 3,
        "heuristic_only": False,
        "constraint_evidence": {
            "known_prefixes": constraints,
            "known_plaintexts": [],
            "constraints_supplied": bool(constraints),
            "crib_source": "prompt" if constraint_verified else "none",
            "verified": constraint_verified,
        },
    }


def _complete_atbash_proof() -> dict[str, Any]:
    proof = _atbash_proof(heuristic_only=False)
    proof["constraint_evidence"]["known_prefixes"] = ["FRET{TEST}"]
    return proof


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
        "schema_version": 3,
        "heuristic_only": heuristic_only,
        "constraint_evidence": {
            "known_prefixes": constraints,
            "known_plaintexts": [],
            "constraints_supplied": bool(constraints),
            "crib_source": "prompt" if constraint_verified else "none",
            "verified": constraint_verified,
        },
    }


def _run_python(payload: dict[str, Any]) -> str:
    return "exit_code=0\n[stdout]\n" + json.dumps(payload, ensure_ascii=False)


def _context(
    prompt: str,
    answer: str,
    payload: dict[str, Any] | None = None,
    status: str | None = None,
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
        status=status,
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
        proof = _substitution_proof()
        proof["constraint_evidence"]["known_prefixes"] = ["FRET TEST"]
        payload = {"crypto_proof": proof}
        result = self.verifier.verify(
            _context(
                "已知完整明文是 FRET TEST，密文 UIVG GVHG，请解密。",
                "FRET TEST",
                payload,
            )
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
            any("启发式" in reason for reason in blocked.reasons),
            blocked,
        )
        self.assertEqual(blocked.details["heuristic_proofs"], 1)

    def test_blind_caesar_candidate_with_strong_semantics_is_accepted(self) -> None:
        proof = _caesar_proof(constraint_verified=False)
        proof["heuristic_only"] = True
        result = self.verifier.verify(
            _context(
                "密文 KHOOR ZRUOG，请解密。",
                "HELLO WORLD",
                {"crypto_proof": proof},
            )
        )
        self.assertEqual(result.status, "passed", result)
        self.assertEqual(result.details["proofs"], 1)

    def test_weak_semantic_candidate_is_not_a_strong_solution(self) -> None:
        proof = {
            "kind": "caesar",
            "ciphertext": "ABCDEFG",
            "candidate": "ZABCDEF",
            "shift": 1,
            "schema_version": 3,
            "heuristic_only": False,
        }
        prompt = "密文 ABCDEFG，请解密。"
        blocked = self.verifier.verify(
            _context(prompt, "ZABCDEF", {"crypto_proof": proof})
        )
        self.assertEqual(blocked.status, "blocked", blocked)
        self.assertEqual(blocked.details["heuristic_proofs"], 1)

        partial = self.verifier.verify(
            _context(
                prompt,
                "候选是 ZABCDEF，尚未验证（partial）。",
                {"crypto_proof": proof},
                "partial",
            )
        )
        self.assertEqual(partial.status, "partial", partial)

    def test_format_prefix_alone_is_not_a_strong_prompt_crib(self) -> None:
        candidate = "flag{zzqxzvbnmklpqrstuvwxyz}"
        ciphertext = "qpmu{mkujnimryyyaudggfzillk}"
        prompt = f"已知 flag 前缀是 flag{{，密文 {ciphertext}，请解密得到 flag。"
        proof = {
            "kind": "vigenere",
            "ciphertext": ciphertext,
            "candidate": candidate,
            "key": "LEMON",
            "schema_version": 3,
            "heuristic_only": False,
            "constraint_evidence": {
                "known_prefixes": ["flag{"],
                "known_plaintexts": [],
                "constraints_supplied": True,
                "crib_source": "prompt",
                "verified": True,
            },
        }
        result = self.verifier.verify(
            _context(prompt, candidate, {"crypto_proof": proof})
        )
        self.assertEqual(result.status, "blocked", result)
        self.assertEqual(result.details.get("heuristic_proofs"), 1)
        self.assertTrue(
            any("启发式" in reason for reason in result.reasons),
            result,
        )

        # A punctuation-only remainder is not residual semantic evidence
        # either: the prompt only supplied the format prefix.
        empty_candidate = "FRET{}"
        empty_proof = _atbash_proof(heuristic_only=False)
        empty_proof["ciphertext"] = "UIVG{}"
        empty_proof["candidate"] = empty_candidate
        empty_prompt = "已知 flag 前缀是 FRET{，密文 UIVG{}，请解密得到 flag。"
        empty_result = self.verifier.verify(
            _context(empty_prompt, empty_candidate, {"crypto_proof": empty_proof})
        )
        self.assertEqual(empty_result.status, "blocked", empty_result)

    def test_english_looking_residual_does_not_rescue_partial_crib(self) -> None:
        candidate = "flag{this is a made up answer}"
        key = "flagthisisamadeupanswer"
        ciphertext = "kwam{moqk qk a yagi oe aaksii}"
        prompt = f"已知 flag 前缀是 flag{{，密文 {ciphertext}，请解密得到 flag。"
        proof = {
            "kind": "vigenere",
            "ciphertext": ciphertext,
            "candidate": candidate,
            "key": key,
            "schema_version": 3,
            "heuristic_only": False,
            "constraint_evidence": {
                "known_prefixes": ["flag{"],
                "known_plaintexts": [],
                "constraints_supplied": True,
                "crib_source": "prompt",
                "verified": True,
            },
        }
        self.assertEqual(sum(char.isalpha() for char in key), 23)

        result = self.verifier.verify(
            _context(prompt, candidate, {"crypto_proof": proof})
        )
        self.assertEqual(result.status, "blocked", result)
        self.assertEqual(result.details.get("heuristic_proofs"), 1)
        self.assertTrue(
            any("启发式" in reason for reason in result.reasons),
            result,
        )

        # An unverified Vigenere candidate may still be reported honestly as
        # partial; only an exact delivery based on it is forbidden.
        partial = self.verifier.verify(
            _context(
                prompt,
                f"候选是 {candidate}，但尚未验证（partial）。",
                {"crypto_proof": proof},
                "partial",
            )
        )
        self.assertEqual(partial.status, "partial", partial)

    def test_complete_prompt_grounded_crib_is_still_strong(self) -> None:
        proof = _atbash_proof(heuristic_only=False)
        proof["constraint_evidence"]["known_prefixes"] = ["FRET{TEST}"]
        prompt = "已知完整明文是 FRET{TEST}，密文 UIVG{GVHG}，请解密。"
        result = self.verifier.verify(
            _context(prompt, "FRET{TEST}", {"crypto_proof": proof})
        )
        self.assertEqual(result.status, "passed", result)

    def test_strong_vigenere_candidate_is_accepted_and_long_key_rejected(self) -> None:
        passed = self.verifier.verify(
            _context(
                "密文 LXFOPVEFRNHR，请破译。",
                "ATTACKATDAWN",
                {
                    "crypto_proof": {
                        "kind": "vigenere",
                        "ciphertext": "LXFOPVEFRNHR",
                        "candidate": "ATTACKATDAWN",
                        "key": "LEMON",
                        "schema_version": 3,
                        "heuristic_only": True,
                    }
                },
            )
        )
        self.assertEqual(passed.status, "passed", passed)

        blocked = self.verifier.verify(
            _context(
                "密文 LXFOPVEFOEIB，请破译。",
                "ATTACKATDAWN",
                {
                    "crypto_proof": {
                        "kind": "vigenere",
                        "ciphertext": "LXFOPVEFOEIB",
                        "candidate": "ATTACKATDAWN",
                        "key": "LEMONLEM",
                        "schema_version": 3,
                    }
                },
            )
        )
        self.assertEqual(blocked.status, "blocked", blocked)

    def test_xor_and_rsa_proofs_are_replayed(self) -> None:
        xor = self.verifier.verify(
            _context(
                "密文 0a070e0e0d62150d100e06，请解密。",
                "HELLO WORLD",
                {
                    "crypto_proof": {
                        "kind": "xor",
                        "ciphertext": "0a070e0e0d62150d100e06",
                        "ciphertext_hex": "0a070e0e0d62150d100e06",
                        "key_hex": "42",
                        "candidate": "HELLO WORLD",
                        "schema_version": 3,
                    }
                },
            )
        )
        self.assertEqual(xor.status, "passed", xor)

        rsa = self.verifier.verify(
            _context(
                "RSA 密文 880810，e=65537，n=1022117，请解密。",
                "OK",
                {
                    "crypto_proof": {
                        "kind": "rsa",
                        "ciphertext": "880810",
                        "c": 880810,
                        "e": 65537,
                        "n": 1022117,
                        "plaintext": 20299,
                        "p": 1009,
                        "q": 1013,
                        "candidate": "OK",
                        "schema_version": 3,
                    }
                },
            )
        )
        self.assertEqual(rsa.status, "passed", rsa)

        tampered = self.verifier.verify(
            _context(
                "RSA 密文 880810，e=65537，n=1022117，请解密。",
                "OK",
                {
                    "crypto_proof": {
                        "kind": "rsa",
                        "ciphertext": "880810",
                        "c": 880810,
                        "e": 65537,
                        "n": 1022117,
                        "plaintext": 20298,
                        "candidate": "OK",
                        "schema_version": 3,
                    }
                },
            )
        )
        self.assertEqual(tampered.status, "blocked", tampered)

    def test_nested_proofs_from_candidate_lists_are_extracted(self) -> None:
        payload = {
            "method": "solver",
            "candidates": [
                {
                    "candidate": "FRET{TEST}",
                    "crypto_proof": _complete_atbash_proof(),
                }
            ],
        }
        result = self.verifier.verify(
            _context(_FULL_FLAG_PROMPT, "FRET{TEST}", payload)
        )
        self.assertEqual(result.status, "passed")
        self.assertEqual(result.details["proofs"], 1)

    def test_heuristic_candidate_is_only_allowed_as_partial(self) -> None:
        payload = {
            "crypto_proof": _atbash_proof(
                heuristic_only=True,
                constraint_verified=False,
            )
        }
        prompt = "密文 UIVG{GVHG}，请解密。"
        exact = self.verifier.verify(
            _context(prompt, "FRET{TEST}", payload)
        )
        self.assertEqual(exact.status, "blocked")

        partial = self.verifier.verify(
            _context(
                prompt,
                "当前只有启发式候选 FRET{TEST}，尚未验证（partial）。",
                payload,
            )
        )
        self.assertEqual(partial.status, "partial")
        self.assertEqual(partial.details["heuristic_proofs"], 1)

    def test_partial_answer_without_proof_is_allowed(self) -> None:
        partial = self.verifier.verify(
            _context(_FLAG_PROMPT, "候选是 FRET{TEST}，但当前未验证。")
        )
        self.assertEqual(partial.status, "partial")

        blocked = self.verifier.verify(
            _context(_FLAG_PROMPT, "FRET{TEST}")
        )
        self.assertEqual(blocked.status, "blocked")

    def test_explicit_status_overrides_answer_markers(self) -> None:
        partial = self.verifier.verify(
            _context(_FLAG_PROMPT, "FRET{TEST}", status="partial")
        )
        self.assertEqual(partial.status, "partial")

        blocked = self.verifier.verify(
            _context(
                _FLAG_PROMPT,
                "FRET{TEST}（文本里写着未验证，但状态是 exact）",
                status="exact",
            )
        )
        self.assertEqual(blocked.status, "blocked")
        self.assertTrue(is_partial_answer("未验证", "exact") is False)
        self.assertTrue(is_partial_answer("完全确定", "partial") is True)
        self.assertIsNone(normalize_finish_status("unknown"))

    def test_flagged_answer_examples_do_not_override_a_valid_candidate(self) -> None:
        result = self.verifier.verify(
            _context(
                _FULL_FLAG_PROMPT,
                "失败示例 FRET{WRONG}；最终采用 FRET{TEST}。",
                {"crypto_proof": _complete_atbash_proof()},
            )
        )
        self.assertEqual(result.status, "passed", result)

    def test_unknown_proof_kind_is_rejected(self) -> None:
        payload = {
            "crypto_proof": {
                "kind": "rot47",
                "ciphertext": "AAAA",
                "candidate": "FRET{TEST}",
                "heuristic_only": False,
            }
        }
        result = self.verifier.verify(
            _context("密文 AAAA，请解密得到 flag。", "FRET{TEST}", payload)
        )
        self.assertEqual(result.status, "blocked")
        self.assertTrue(
            any("不支持的 crypto proof kind" in error for error in result.details["errors"]),
            result,
        )

    def test_unsupported_proof_schema_version_is_rejected(self) -> None:
        proof = _caesar_proof()
        proof["schema_version"] = 999
        result = self.verifier.verify(
            _context(_CAESAR_PROMPT, "HELLO WORLD", {"crypto_proof": proof})
        )
        self.assertEqual(result.status, "blocked")
        self.assertTrue(
            any("schema 版本" in error for error in result.details["errors"]),
            result,
        )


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
        proof_payload = {"crypto_proof": _complete_atbash_proof()}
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
        agent, llm = self._agent(
            responses,
            _run_python(proof_payload),
            prompt=_FULL_FLAG_PROMPT,
        )
        result = agent.run()
        self.assertEqual(result["answer"], "FRET{TEST}")
        self.assertEqual(len(llm.calls), 2)
        self.assertEqual(agent.ledger.records[0].tool, "run_python")

    def test_finish_status_partial_is_honored(self) -> None:
        responses = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {
                            "answer": "FRET{TEST}",
                            "outputs": [],
                            "status": "partial",
                        },
                        "call_finish_partial",
                    )
                ],
            }
        ]
        agent, llm = self._agent(responses, "unused", prompt=_FLAG_PROMPT)
        result = agent.run()
        self.assertEqual(result["answer"], "FRET{TEST}")
        self.assertEqual(len(llm.calls), 1)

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

    def test_finish_gate_requires_task_file_and_accepts_listed_output(self) -> None:
        (self.cwd / "answer.txt").write_text("done", encoding="utf-8")
        responses = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {"answer": "完成。", "outputs": []},
                        "call_missing_file",
                    )
                ],
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {
                            "answer": "完成。",
                            "outputs": [
                                {
                                    "path": "answer.txt",
                                    "content": "最终交付答案",
                                }
                            ],
                        },
                        "call_with_file",
                    )
                ],
            },
        ]
        agent, llm = self._agent(
            responses,
            "unused",
            prompt="请将结果保存到 answer.txt。",
            max_steps=2,
        )
        result = agent.run()
        self.assertEqual(result["answer"], "完成。")
        self.assertEqual(
            result["outputs"],
            [{"path": "answer.txt", "content": "最终交付答案"}],
        )
        self.assertEqual(len(llm.calls), 2)
        feedback = [
            message
            for message in llm.calls[1]["messages"]
            if message.get("role") == "tool"
            and message.get("tool_call_id") == "call_missing_file"
        ]
        self.assertIn("outputs", feedback[0]["content"])


class OutputVerifierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cwd = Path(self.tmp.name).resolve()
        self.verifier = OutputVerifier()

    def _context(
        self,
        prompt: str,
        outputs: list[Any],
        *,
        workspace: Path | None = None,
    ) -> VerificationContext:
        return VerificationContext(
            prompt=prompt,
            answer="完成",
            outputs=tuple(outputs),
            ledger=EvidenceLedger(),
            workspace=self.cwd if workspace is None else workspace,
        )

    def test_required_output_extraction_ignores_inputs_urls_and_negation(self) -> None:
        cases = {
            "请将结果保存到 answer.txt。": ("answer.txt",),
            "请将结果写入 `out/result.json`。": ("out/result.json",),
            "读取 input.txt 后，生成 report.md。": ("report.md",),
            "Read input.txt and write result.csv.": ("result.csv",),
            "Do not create temp.txt; only return the answer.": (),
            "请直接回答问题，不需要创建文件。": (),
            "请参考 https://example.com/file.txt。": (),
            "最终答案写入（answer.txt）。": ("answer.txt",),
            "请生成「out/report.md」。": ("out/report.md",),
            "请写入answer.txt": ("answer.txt",),
            "读取（input.txt）后生成 report.md。": ("report.md",),
            "result.txt 作为输出文件。": ("result.txt",),
            "The deliverable is `report.md`.": ("report.md",),
            "answer.txt must be written.": ("answer.txt",),
            "请将推导过程写入 solution.md，最终答案写入 answer.txt。": (
                "solution.md",
                "answer.txt",
            ),
            "请生成 results/最终报告.txt": ("results/最终报告.txt",),
            "请将最终结果保存到 results/final report.txt。": (
                "results/final report.txt",
            ),
            "请生成 results/result(1).txt": ("results/result(1).txt",),
            "请写入 a.txt": ("a.txt",),
            "write the report to out/final report.txt": (
                "out/final report.txt",
            ),
        }
        for prompt, expected in cases.items():
            with self.subTest(prompt=prompt):
                self.assertEqual(required_output_paths(prompt), expected)

    def test_unicode_spaced_and_parenthesized_outputs_participate_in_gate(self) -> None:
        cases = (
            ("请生成 results/最终报告.txt", "results/最终报告.txt"),
            (
                "请将最终结果保存到 results/final report.txt。",
                "results/final report.txt",
            ),
            ("请生成 results/result(1).txt", "results/result(1).txt"),
        )
        for prompt, relative in cases:
            with self.subTest(relative=relative):
                missing = CompletionGate().check(
                    prompt=prompt,
                    answer="完成",
                    outputs=[],
                    ledger=EvidenceLedger(),
                    workspace=self.cwd,
                )
                self.assertFalse(missing.passed)

                target = self.cwd / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("ok", encoding="utf-8")
                omitted = CompletionGate().check(
                    prompt=prompt,
                    answer="完成",
                    outputs=[],
                    ledger=EvidenceLedger(),
                    workspace=self.cwd,
                )
                self.assertFalse(omitted.passed)
                self.assertIn("未列入 outputs", omitted.failure_text)

                passed = CompletionGate().check(
                    prompt=prompt,
                    answer="完成",
                    outputs=[{"path": relative, "content": "结果"}],
                    ledger=EvidenceLedger(),
                    workspace=self.cwd,
                )
                self.assertTrue(passed.passed, passed)

    def test_unparseable_delivery_requirement_blocks_empty_outputs(self) -> None:
        prompt = "请将结果保存到一个文件，文件名自定。"
        self.assertEqual(required_output_paths(prompt), ())
        blocked = CompletionGate().check(
            prompt=prompt,
            answer="完成",
            outputs=[],
            ledger=EvidenceLedger(),
            workspace=self.cwd,
        )
        self.assertFalse(blocked.passed)
        self.assertIn("无法可靠解析文件名", blocked.failure_text)

        (self.cwd / "result.txt").write_text("ok", encoding="utf-8")
        passed = CompletionGate().check(
            prompt=prompt,
            answer="完成",
            outputs=[{"path": "result.txt", "content": "结果"}],
            ledger=EvidenceLedger(),
            workspace=self.cwd,
        )
        self.assertTrue(passed.passed, passed)

    def test_plain_text_requests_do_not_trigger_unresolved_delivery(self) -> None:
        prompts = (
            "请直接回答问题，不需要创建文件。",
            "请只输出一段纯文本回答，不要调用工具。",
            "请只回复 OK，不要创建任何文件。",
            "请输出文件内容。",
        )
        for prompt in prompts:
            with self.subTest(prompt=prompt):
                report = CompletionGate().check(
                    prompt=prompt,
                    answer="完成",
                    outputs=[],
                    ledger=EvidenceLedger(),
                    workspace=self.cwd,
                )
                self.assertTrue(report.passed, report)

    def test_explanatory_and_code_questions_about_files_do_not_need_outputs(self) -> None:
        prompts = (
            "请解释如何将数据保存到文件。",
            "请编写一个函数，将字典写入 JSON 文件。",
            "请总结生成文件时设置权限的最佳实践。",
            "Please explain how to save a file in Python.",
            "请说明 output file 的含义。",
            "请解释 output file 是什么。",
            "Please write a function to save a file in Python.",
            "What does output file mean?",
            "How do I write a file in Python?",
            "Please summarize best practices for setting permissions when saving files.",
        )
        for prompt in prompts:
            with self.subTest(prompt=prompt):
                report = CompletionGate().check(
                    prompt=prompt,
                    answer="这是解释性回答。",
                    outputs=[],
                    ledger=EvidenceLedger(),
                    workspace=self.cwd,
                )
                self.assertTrue(report.passed, report)

    def test_descriptive_text_and_output_directories_do_not_corrupt_paths(self) -> None:
        cases = (
            ("请生成PDF格式的报告 final.pdf。", "final.pdf"),
            ("请生成一份销售分析报告 report.docx。", "report.docx"),
            ("请生成 HTML 页面 index.html。", "index.html"),
            ("请生成 output/final report.txt。", "output/final report.txt"),
            (
                "Please write the report to output/final report.txt.",
                "output/final report.txt",
            ),
            ("请生成 output 目录下的 report.txt。", "output/report.txt"),
        )
        for prompt, relative in cases:
            with self.subTest(prompt=prompt):
                self.assertEqual(required_output_paths(prompt), (relative,))

                missing = CompletionGate().check(
                    prompt=prompt,
                    answer="完成",
                    outputs=[],
                    ledger=EvidenceLedger(),
                    workspace=self.cwd,
                )
                self.assertFalse(missing.passed, missing)

                target = self.cwd / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("ok", encoding="utf-8")
                passed = CompletionGate().check(
                    prompt=prompt,
                    answer="完成",
                    outputs=[{"path": relative, "content": "结果"}],
                    ledger=EvidenceLedger(),
                    workspace=self.cwd,
                )
                self.assertTrue(passed.passed, passed)

    def test_existing_relative_output_passes_gate(self) -> None:
        (self.cwd / "answer.txt").write_text("ok", encoding="utf-8")
        report = CompletionGate().check(
            prompt="请将结果保存到 answer.txt。",
            answer="完成",
            outputs=[{"path": "answer.txt", "content": "答案"}],
            ledger=EvidenceLedger(),
            workspace=self.cwd,
        )
        self.assertTrue(report.passed, report)
        self.assertEqual(report.summary, "outputs=passed")

    def test_missing_or_omitted_required_output_is_blocked(self) -> None:
        prompt = "请将结果保存到 answer.txt。"
        report = CompletionGate().check(
            prompt=prompt,
            answer="完成",
            outputs=[],
            ledger=EvidenceLedger(),
            workspace=self.cwd,
        )
        self.assertFalse(report.passed)
        self.assertIn("不存在", report.failure_text)

        (self.cwd / "answer.txt").write_text("ok", encoding="utf-8")
        report = CompletionGate().check(
            prompt=prompt,
            answer="完成",
            outputs=[],
            ledger=EvidenceLedger(),
            workspace=self.cwd,
        )
        self.assertFalse(report.passed)
        self.assertIn("未列入 outputs", report.failure_text)

        (self.cwd / "other.txt").write_text("ok", encoding="utf-8")
        report = CompletionGate().check(
            prompt=prompt,
            answer="完成",
            outputs=[{"path": "other.txt", "content": "其他文件"}],
            ledger=EvidenceLedger(),
            workspace=self.cwd,
        )
        self.assertFalse(report.passed)
        self.assertIn("answer.txt", report.failure_text)

    def test_nonexistent_or_directory_output_is_blocked(self) -> None:
        (self.cwd / "dir").mkdir()
        for path in ("missing.txt", "dir"):
            with self.subTest(path=path):
                result = self.verifier.verify(
                    self._context("完成", [{"path": path, "content": "说明"}])
                )
                self.assertEqual(result.status, "blocked", result)

    def test_unsafe_absolute_traversal_and_protected_paths_are_blocked(self) -> None:
        (self.cwd / "answer.txt").write_text("ok", encoding="utf-8")
        trace_dir = self.cwd / "题目调用轨迹"
        trace_dir.mkdir()
        (trace_dir / "trace.json").write_text("{}", encoding="utf-8")
        cases = [
            str(self.cwd / "answer.txt"),
            "../answer.txt",
            "sub/../../answer.txt",
            ".",
            "题目调用轨迹/trace.json",
        ]
        for path in cases:
            with self.subTest(path=path):
                result = self.verifier.verify(
                    self._context("完成", [{"path": path, "content": "说明"}])
                )
                self.assertEqual(result.status, "blocked", result)

    def test_required_file_must_exist_even_when_listed(self) -> None:
        result = self.verifier.verify(
            self._context(
                "请将结果保存到 answer.txt。",
                [{"path": "answer.txt", "content": "答案"}],
            )
        )
        self.assertEqual(result.status, "blocked")
        self.assertTrue(
            any("不存在" in reason for reason in result.reasons),
            result,
        )

    def test_output_validation_without_workspace_is_blocked(self) -> None:
        (self.cwd / "answer.txt").write_text("ok", encoding="utf-8")
        missing = VerificationContext(
            prompt="完成",
            answer="完成",
            outputs=({"path": "answer.txt", "content": "答案"},),
            ledger=EvidenceLedger(),
            workspace=None,
        )
        self.assertEqual(self.verifier.verify(missing).status, "blocked")

    def test_outputs_without_required_file_are_still_validated(self) -> None:
        (self.cwd / "result.txt").write_text("ok", encoding="utf-8")
        passed = self.verifier.verify(
            self._context("完成", [{"path": "result.txt", "content": "结果"}])
        )
        self.assertEqual(passed.status, "passed")
        blocked = self.verifier.verify(
            self._context("完成", [{"path": "missing.txt", "content": "结果"}])
        )
        self.assertEqual(blocked.status, "blocked")


class CompletionGateTest(unittest.TestCase):
    def test_explicit_partial_without_verifier_results_disallows_review(self) -> None:
        report = CompletionGate(VerifierRegistry([])).check(
            prompt="普通问答",
            answer="未能确证。",
            outputs=[],
            ledger=EvidenceLedger(),
            status="partial",
        )
        self.assertTrue(report.passed)
        self.assertTrue(report.partial)
        self.assertFalse(report.allow_commitment_review)

    def test_default_gate_wires_domain_and_output_verifiers(self) -> None:
        self.assertEqual(
            CompletionGate().registry.names(),
            ("crypto_proof", "research_evidence", "outputs"),
        )


class VerifierErrorTests(unittest.TestCase):
    def test_broken_verifier_is_reported_but_does_not_block(self) -> None:
        class BrokenVerifier:
            name = "broken"

            def applies(self, context: VerificationContext) -> bool:
                return True

            def verify(self, context: VerificationContext):
                raise AttributeError("broken verifier")

        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            report = CompletionGate(
                VerifierRegistry([BrokenVerifier()])
            ).check(
                prompt="任务",
                answer="完成",
                outputs=(),
                ledger=EvidenceLedger(),
            )
        self.assertEqual(len(report.results), 1)
        self.assertEqual(report.results[0].status, "verifier_error")
        self.assertFalse(report.results[0].blocking)
        self.assertTrue(report.passed)
        self.assertIn("verifier_error", report.summary)
        self.assertIn("AttributeError: broken verifier", stderr.getvalue())
        self.assertIn("Traceback", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
