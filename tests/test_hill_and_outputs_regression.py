from __future__ import annotations

import base64
import importlib.util
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from hb_agent.agent import Agent, AgentRunError
from hb_agent.crypto_verifier import CryptoProofVerifier
from hb_agent.llm import ModelError
from hb_agent.redact import Redactor
from hb_agent.time_policy import has_high_entropy_ciphertext
from hb_agent.tool_registry import BASE_TOOL_SCHEMAS
from hb_agent.trace import TraceWriter, validate_trace_file
from hb_agent.verification import EvidenceLedger, VerificationContext

_REPO_ROOT = Path(__file__).resolve().parents[1]
_KIT_PATH = (
    _REPO_ROOT
    / "hb_agent"
    / "skills_data"
    / "cryptanalysis"
    / "scripts"
    / "crypto_kit.py"
)


def _load_kit() -> Any:
    spec = importlib.util.spec_from_file_location("crypto_kit_under_test", _KIT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _invert_mod256(matrix: list[list[int]]) -> list[list[int]]:
    n = len(matrix)
    aug = [
        [v % 256 for v in row]
        + [1 if i == j else 0 for j in range(n)]
        for i, row in enumerate(matrix)
    ]
    for col in range(n):
        pivot = next(
            (r for r in range(col, n) if aug[r][col] % 2 == 1), None
        )
        if pivot is None:
            raise ValueError("matrix is not invertible mod 256")
        aug[col], aug[pivot] = aug[pivot], aug[col]
        inv_p = pow(aug[col][col] % 256, -1, 256)
        aug[col] = [(v * inv_p) % 256 for v in aug[col]]
        for r in range(n):
            if r == col:
                continue
            factor = aug[r][col]
            aug[r] = [
                (a - factor * b) % 256 for a, b in zip(aug[r], aug[col])
            ]
    return [row[n:] for row in aug]


def _make_key(n: int, seed: int) -> list[list[int]]:
    rng = random.Random(seed)
    mat = [[1 if i == j else 0 for j in range(n)] for i in range(n)]
    for _ in range(30):
        i, j = rng.sample(range(n), 2)
        factor = rng.randint(1, 255)
        mat[i] = [(a + factor * b) % 256 for a, b in zip(mat[i], mat[j])]
    mat[0] = [(v * rng.choice([3, 5, 7])) % 256 for v in mat[0]]
    return mat


def _encrypt_hill(text: str, key: list[list[int]]) -> tuple[str, bytes]:
    n = len(key)
    raw = text.encode("utf-8")
    pad_len = (-len(raw)) % n
    pad = bytes([pad_len]) * pad_len if pad_len else b""
    data = raw + pad
    out = bytearray()
    for offset in range(0, len(data), n):
        vec = data[offset : offset + n]
        for row in key:
            out.append(sum(a * b for a, b in zip(row, vec)) % 256)
    return base64.b64encode(bytes(out)).decode("ascii"), data


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class _LocalToolbox:
    """Minimal real-subprocess toolbox for run_python, tracking cwd changes."""

    def __init__(self, cwd: Path) -> None:
        self.cwd = cwd
        self.written: set[Path] = set()
        self.deadline: float | None = None

    def set_deadline(self, deadline: float | None) -> None:
        self.deadline = deadline

    def tool_schemas(self) -> list[dict[str, Any]]:
        return BASE_TOOL_SCHEMAS

    def execute(self, name: str, arguments: dict[str, Any]) -> str:
        if name != "run_python":
            return "工具执行成功"
        code = str(arguments.get("code") or "")
        try:
            proc = subprocess.run(
                [sys.executable, "-X", "utf8", "-c", code],
                cwd=str(self.cwd),
                capture_output=True,
                text=True,
                timeout=20,
                encoding="utf-8",
                errors="replace",
            )
        except Exception as exc:  # pragma: no cover - defensive
            return f"exit_code=1\n{type(exc).__name__}: {exc}"
        for path in self.cwd.iterdir():
            if path.is_file() and path.name != ".hb_trace_dir":
                self.written.add(path.resolve())
        return f"exit_code={proc.returncode}\n{proc.stdout}{proc.stderr}"


class _FakeLLM:
    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self.responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def chat(
        self, messages: list[dict[str, Any]], tools: Any = None, **kwargs: Any
    ) -> dict[str, Any]:
        self.calls.append({"messages": list(messages), "tools": tools, "kwargs": kwargs})
        if not self.responses:
            raise ModelError("fake llm ran out of scripted responses")
        return self.responses.pop(0)


class _AlwaysErrorLLM:
    def __init__(self, error: ModelError) -> None:
        self.error = error
        self.calls = 0

    def chat(
        self, messages: list[dict[str, Any]], tools: Any = None, **kwargs: Any
    ) -> dict[str, Any]:
        self.calls += 1
        raise self.error


def _tool_call(name: str, arguments: dict[str, Any], call_id: str) -> dict[str, Any]:
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": json.dumps(arguments, ensure_ascii=False)},
    }


class HillVariantsAndVerifierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.kit = _load_kit()

    def test_hill_given_key_decrypt_matrix_and_crib_variants(self) -> None:
        key = _make_key(4, seed=42)
        decrypt = _invert_mod256(key)
        plaintext = (
            "明川机电有限公司2026年度框架协议补充说明：东沙镇交付点第一批备货24台，"
            "物流在途预估27台。合同约定第二批称重仪实际交付数量为30台，其余型号不计入本次结算。"
            "验货负责人李工应在月末前完成签章确认，逾期视为自动放弃复检权利。"
        )
        b64, raw_padded = _encrypt_hill(plaintext, key)
        prompt = (
            "# Hill 密码\n"
            "明文按 UTF-8 编码后按 4 个整数一组分块（列向量）乘矩阵，模 256 运算。\n"
            f"密文（Base64）：\n{b64}\n"
            "问题：明川机电第二批称重仪按合同应交付多少台？"
        )
        self.assertTrue(has_high_entropy_ciphertext(prompt))

        # Variant 1: key matrix given explicitly via prompt kwargs.
        res_key = self.kit.solve_hill_prompt(prompt, key_matrix=key)
        self.assertTrue(res_key.get("found"), res_key.get("error"))
        self.assertEqual(res_key["plaintext"], plaintext)
        self.assertEqual(res_key["method"], "given_key")

        # Variant 2: decrypt matrix given.
        res_dec = self.kit.solve_hill_prompt(prompt, decrypt_matrix=decrypt)
        self.assertTrue(res_dec.get("found"))
        self.assertEqual(res_dec["plaintext"], plaintext)

        # Variant 3: width + long known-plaintext crib (affine/unimodular GF(2) row solver).
        res_crib = self.kit.solve_hill_prompt(
            prompt, crib="明川机电有限公司", width=4
        )
        self.assertTrue(res_crib.get("found"), res_crib.get("error"))
        self.assertEqual(res_crib["plaintext"], plaintext)
        self.assertEqual(res_crib["method"], "crib_solve")

        # PKCS#7 / trailing pad handling: raw decrypted bytes include pad tail,
        # but `plaintext` and proof candidate are the clean UTF-8 text, and the
        # runtime proof replays full padded bytes through CryptoProofVerifier.
        self.assertEqual(res_crib["padding_hex"], raw_padded[len(plaintext.encode("utf-8")):].hex())

        ledger = EvidenceLedger()
        ledger.record(
            step=1,
            call_id="c1",
            tool="run_python",
            arguments={"code": "solve"},
            result="exit_code=0\n" + json.dumps(res_crib["proof"], ensure_ascii=False),
            ok=True,
        )
        ctx = VerificationContext(
            prompt=prompt,
            answer="30台",
            outputs=(),
            status="exact",
            ledger=ledger,
            workspace=Path(tempfile.gettempdir()),
        )
        verdict = CryptoProofVerifier().verify(ctx)
        self.assertEqual(verdict.status, "passed", verdict.reasons)

        # Tampered decrypt matrix must be rejected.
        tampered_proof = json.loads(json.dumps(res_crib["proof"], ensure_ascii=False))
        inner = tampered_proof.get("crypto_proof", tampered_proof)
        target = inner.get("decrypt_matrix")
        if isinstance(target, list) and target and isinstance(target[0], list):
            target[0][0] = (target[0][0] + 1) % 256
            ledger_bad = EvidenceLedger()
            ledger_bad.record(
                step=1,
                call_id="c2",
                tool="run_python",
                arguments={"code": "solve"},
                result="exit_code=0\n" + json.dumps(tampered_proof, ensure_ascii=False),
                ok=True,
            )
            ctx_bad = VerificationContext(
                prompt=prompt,
                answer="30台",
                outputs=(),
                status="exact",
                ledger=ledger_bad,
                workspace=Path(tempfile.gettempdir()),
            )
            self.assertNotEqual(
                CryptoProofVerifier().verify(ctx_bad).status, "passed"
            )


class AgentOutputsClosureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cwd = Path(self.tmp.name).resolve()
        self.trace_dir = self.cwd / ".traces"
        self.trace_dir.mkdir()

    def _make_agent(
        self, llm: Any, prompt: str, max_steps: int = 6
    ) -> Agent:
        trace = TraceWriter(self.trace_dir, Redactor([]))
        self.addCleanup(trace.close)
        return Agent(
            prompt=prompt,
            llm=llm,
            trace=trace,
            toolbox=_LocalToolbox(self.cwd),  # type: ignore[arg-type]
            max_steps=max_steps,
            log=lambda _message: None,
            time_budget=30,
            final_reserve=5,
            clock=_Clock(),
        )

    def test_finish_rejects_missing_listing_then_accepts_absolute_path_normalized(self) -> None:
        # Model runs python to write result5.json, first forgets outputs (must be
        # rejected by gate with corrective feedback), second lists abs path.
        write_code = (
            "import json, pathlib\n"
            "pathlib.Path('result5.json').write_text("
            "json.dumps({'answer': '30台'}, ensure_ascii=False), encoding='utf-8')\n"
            "print('wrote result5.json')\n"
        )
        abs_path = str(self.cwd / "result5.json")
        responses = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call("run_python", {"code": write_code}, "c1")
                ],
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    _tool_call(
                        "finish",
                        {"answer": "30台", "outputs": [], "status": "exact"},
                        "c2",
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
                            "answer": "30台",
                            "outputs": [{"path": abs_path, "content": "题目要求的 JSON 交付文件"}],
                            "status": "exact",
                        },
                        "c3",
                    )
                ],
            },
        ]
        llm = _FakeLLM(responses)
        agent = self._make_agent(llm, "请把计算结果保存到 result5.json。")
        result = agent.run()
        self.assertEqual(len(llm.calls), 3)
        self.assertEqual(result["answer"], "30台")
        self.assertEqual(
            result["outputs"],
            [{"path": "result5.json", "content": "题目要求的 JSON 交付文件"}],
        )
        self.assertTrue((self.cwd / "result5.json").is_file())
        feedback = [
            m["content"]
            for m in llm.calls[2]["messages"]
            if m.get("role") == "tool" and m.get("tool_call_id") == "c2"
        ]
        self.assertTrue(feedback)
        self.assertIn("outputs", feedback[0])

    def test_final_structured_answer_with_empty_outputs_auto_recovers_written_file(self) -> None:
        # Model writes result5.json via python, then emits final JSON directly
        # (not via finish tool) with outputs=[]: final result must still list it.
        write_code = (
            "import json, pathlib\n"
            "pathlib.Path('result5.json').write_text("
            "json.dumps({'answer': '30台'}, ensure_ascii=False), encoding='utf-8')\n"
            "print('ok')\n"
        )
        final_json = json.dumps(
            {"answer": "30台", "outputs": [], "status": "exact"}, ensure_ascii=False
        )
        responses = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [_tool_call("run_python", {"code": write_code}, "c1")],
            },
            {"role": "assistant", "content": final_json, "tool_calls": []},
        ]
        llm = _FakeLLM(responses)
        agent = self._make_agent(llm, "请把计算结果保存到 result5.json。")
        result = agent.run()
        paths = [item["path"] for item in result["outputs"]]
        self.assertIn("result5.json", paths)
        self.assertTrue(all(not Path(p).is_absolute() for p in paths))

    def test_model_quota_429_degrades_to_partial_with_valid_trace(self) -> None:
        llm = _AlwaysErrorLLM(ModelError("模型请求失败: HTTP 429: free-models-per-day"))
        agent = self._make_agent(llm, "解密并给出答案", max_steps=4)
        result = agent.run()
        self.assertIn("partial", result["answer"])
        self.assertIsInstance(result["outputs"], list)
        validate_trace_file(Path(result["trace"]))
        self.assertEqual(llm.calls, 3)  # 2 normal loop calls + 1 forced-final attempt

    def test_model_auth_401_still_raises_agent_run_error(self) -> None:
        llm = _AlwaysErrorLLM(ModelError("模型请求失败: HTTP 401: invalid api key"))
        agent = self._make_agent(llm, "请只回复 OK", max_steps=4)
        with self.assertRaises(AgentRunError):
            agent.run()


class TimeAndEntropyGuardTests(unittest.TestCase):
    def test_high_entropy_ciphertext_ignores_chinese_base64(self) -> None:
        chinese_text = "明川机电有限公司年度交付合同与验收记录说明文档。" * 20
        cn_b64 = base64.b64encode(chinese_text.encode("utf-8")).decode("ascii")
        self.assertFalse(has_high_entropy_ciphertext(cn_b64))

        rng = random.Random(7)
        binary = bytes(rng.randrange(256) for _ in range(512))
        bin_b64 = base64.b64encode(binary).decode("ascii")
        self.assertTrue(has_high_entropy_ciphertext(bin_b64))


if __name__ == "__main__":
    unittest.main()
