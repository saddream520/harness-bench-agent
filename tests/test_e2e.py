from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

from hb_agent.trace import validate_trace_file
from mock_server import MockHandler


ROOT = Path(__file__).resolve().parents[1]
KEY = "hb-test-key-123456"


def extract_result(stdout: str) -> dict[str, Any]:
    start_marker = "<hb_result>"
    end_marker = "</hb_result>"
    if stdout.count(start_marker) != 1 or stdout.count(end_marker) != 1:
        raise AssertionError(f"结果标记不唯一: {stdout!r}")
    start = stdout.index(start_marker)
    end = stdout.index(end_marker)
    if end < start:
        raise AssertionError("结果标记顺序错误")
    if stdout[:start] or stdout[end + len(end_marker) :].strip():
        raise AssertionError(f"结果标记外存在输出: {stdout!r}")
    payload = json.loads(stdout[start + len(start_marker) : end])
    if not isinstance(payload, dict):
        raise AssertionError("结果 JSON 不是对象")
    return payload


class AgentEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        MockHandler.expected_key = KEY
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
        cls.server.daemon_threads = True
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.baseurl = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def make_workdir(self) -> Path:
        path = Path(tempfile.mkdtemp(prefix="hb_e2e_")).resolve()
        self.addCleanup(shutil.rmtree, path, ignore_errors=True)
        return path

    def run_agent(
        self,
        prompt: str,
        *,
        cwd: Path | None = None,
        key: str = KEY,
        module: str = "hb_agent.main",
        extra_env: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[bytes], Path]:
        cwd = cwd or self.make_workdir()
        env = os.environ.copy()
        for name in list(env):
            if name.upper() in {
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "HB_TAVILY_API_KEY",
                "TAVILY_API_KEY",
                "HB_TAVILY_KEYLESS",
                "HB_ANYSEARCH_KEY",
                "HB_JINA_API_KEY",
            }:
                env.pop(name, None)
        env["NO_PROXY"] = "127.0.0.1,localhost"
        env["no_proxy"] = env["NO_PROXY"]
        env["PYTHONIOENCODING"] = "utf-8"
        old_path = env.get("PYTHONPATH")
        env["PYTHONPATH"] = str(ROOT) + (
            os.pathsep + old_path if old_path else ""
        )
        if extra_env:
            env.update(extra_env)
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                module,
                "--baseurl",
                self.baseurl,
                "--key",
                key,
                "prompt",
                prompt,
            ],
            cwd=str(cwd),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=120,
        )
        return proc, cwd

    def assert_success(
        self,
        proc: subprocess.CompletedProcess[bytes],
        cwd: Path,
        *,
        key: str = KEY,
    ) -> tuple[dict[str, Any], str, str]:
        stdout = proc.stdout.decode("utf-8")
        stderr = proc.stderr.decode("utf-8", errors="replace")
        self.assertEqual(proc.returncode, 0, msg=f"stderr={stderr}")
        result = extract_result(stdout)
        self.assertIsInstance(result.get("answer"), str)
        self.assertTrue(result["answer"].strip())
        self.assertIsInstance(result.get("outputs"), list)
        trace_path = Path(result["trace"])
        self.assertTrue(trace_path.is_absolute())
        self.assertEqual(trace_path.suffix.lower(), ".jsonl")
        self.assertTrue(trace_path.is_file())
        self.assertNotIn(cwd.resolve(), trace_path.resolve().parents)
        validate_trace_file(trace_path)
        self.assertNotIn(key, stdout)
        self.assertNotIn(key, stderr)
        self.assertNotIn(
            key,
            trace_path.read_text(encoding="utf-8"),
        )
        self.assertNotIn(
            trace_path.name,
            {Path(item["path"]).name for item in result["outputs"]},
        )
        for item in result["outputs"]:
            path = Path(item["path"])
            absolute = path if path.is_absolute() else cwd / path
            self.assertTrue(absolute.is_file(), msg=str(absolute))
            self.assertTrue(str(item.get("content", "")).strip())
        return result, stdout, stderr

    def test_plain_answer_without_files(self) -> None:
        proc, cwd = self.run_agent("请只回复 OK，不要创建任何文件。")
        result, _stdout, stderr = self.assert_success(proc, cwd)
        self.assertEqual(result["outputs"], [])
        self.assertIn("[step", stderr)
        self.assertIn("运行清单:", stderr)
        files = [p for p in cwd.iterdir() if p.is_file() and not p.name.startswith("hb_trace_")]
        self.assertEqual(files, [])

    def test_hello_write_file(self) -> None:
        proc, cwd = self.run_agent("请创建一个 hello.txt 文件，内容写 hello world。")
        result, _stdout, _stderr = self.assert_success(proc, cwd)
        self.assertEqual((cwd / "hello.txt").read_text("utf-8"), "hello world\n")
        self.assertEqual(
            [item["path"] for item in result["outputs"]],
            ["hello.txt"],
        )
        self.assertIn("hello", result["outputs"][0]["content"])

    def test_xlsx_via_run_python(self) -> None:
        proc, cwd = self.run_agent(
            "请用 Python 生成一个销售数据 Excel 文件 sales.xlsx。"
        )
        result, _stdout, _stderr = self.assert_success(proc, cwd)
        self.assertTrue((cwd / "sales.xlsx").is_file())
        self.assertEqual(
            [item["path"] for item in result["outputs"]],
            ["sales.xlsx"],
        )
        try:
            from openpyxl import load_workbook
        except ImportError:
            self.skipTest("当前解释器没有安装 openpyxl")
        workbook = load_workbook(cwd / "sales.xlsx")
        self.assertEqual(workbook.active["A1"].value, "商品")
        workbook.close()

    def test_structured_final_json_and_module_entry(self) -> None:
        proc, cwd = self.run_agent(
            "请直接给出结构化 JSON 最终回答，不要调用工具。",
            module="hb_agent",
        )
        result, _stdout, _stderr = self.assert_success(proc, cwd)
        self.assertEqual(result["answer"], "结构化最终回答完成。")
        self.assertEqual(result["outputs"], [])

    def test_plain_text_answer_falls_back_without_finish(self) -> None:
        proc, cwd = self.run_agent(
            "请只输出一段纯文本回答，不要调用工具。"
        )
        result, _stdout, stderr = self.assert_success(proc, cwd)
        self.assertEqual(result["answer"], "这是纯文本最终回答。")
        self.assertEqual(result["outputs"], [])
        self.assertIn("使用最后的文字回答收尾", stderr)

    def test_tool_error_is_reported_to_model(self) -> None:
        proc, cwd = self.run_agent(
            "请读取一个不存在的文件 missing.txt，遇到工具错误后说明结果。"
        )
        result, _stdout, _stderr = self.assert_success(proc, cwd)
        self.assertIn("missing.txt", result["answer"])
        trace_lines = Path(result["trace"]).read_text("utf-8").splitlines()
        records = [json.loads(line) for line in trace_lines]
        tool_records = [record for record in records if record.get("role") == "tool"]
        self.assertTrue(tool_records)
        self.assertTrue(
            any("工具错误" in record["result"] for record in tool_records),
            msg=tool_records,
        )
        self.assertTrue(
            all(record["seq"] == index for index, record in enumerate(records))
        )
        self.assertEqual(records[0]["role"], "user")

    def test_prompt_image_is_sent_as_multimodal_content(self) -> None:
        prompt = (
            "图片测试：请查看 "
            f"![附件 1]({self.baseurl}/attachment.png) 并回答。"
        )
        proc, cwd = self.run_agent(prompt)
        result, _stdout, _stderr = self.assert_success(proc, cwd)
        self.assertEqual(result["answer"], "image-ok")
        trace_text = Path(result["trace"]).read_text("utf-8")
        self.assertIn("/attachment.png", trace_text)

    def test_history_tool_derivation(self) -> None:
        proc, cwd = self.run_agent(
            "历史统计测试：请计算截止到 2026-12-09 的测试累计值。"
        )
        result, _stdout, _stderr = self.assert_success(proc, cwd)
        self.assertEqual(result["answer"], "历史统计推导结果：100。")
        records = [
            json.loads(line)
            for line in Path(result["trace"]).read_text("utf-8").splitlines()
        ]
        history_records = [
            record
            for record in records
            if record.get("role") == "tool" and record.get("name") == "history"
        ]
        self.assertTrue(history_records)
        payload = json.loads(history_records[0]["result"])
        self.assertEqual(payload["status"], "derived")
        self.assertEqual(payload["value"], 100)

    def test_platform_tool_capabilities(self) -> None:
        proc, cwd = self.run_agent("平台测试：请查看当前支持的平台能力。")
        result, _stdout, _stderr = self.assert_success(proc, cwd)
        self.assertEqual(
            result["answer"],
            "平台能力测试通过：知乎已注册 find 与 observe。",
        )
        records = [
            json.loads(line)
            for line in Path(result["trace"]).read_text("utf-8").splitlines()
        ]
        platform_records = [
            record
            for record in records
            if record.get("role") == "tool" and record.get("name") == "platform"
        ]
        self.assertTrue(platform_records)
        payload = json.loads(platform_records[0]["result"])
        self.assertEqual(payload["action"], "capabilities")
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["platform"], "zhihu")
        self.assertEqual(payload["platforms"][0]["actions"], ["find", "observe"])

    def test_commitment_review_rewrites_hedged_finish(self) -> None:
        proc, cwd = self.run_agent("结论承诺审查测试：请给出简短结论。")
        result, _stdout, stderr = self.assert_success(proc, cwd)
        self.assertTrue(result["answer"].startswith("本科"))
        self.assertNotIn("未能确证", result["answer"])
        self.assertIn("证据仲裁", stderr)

    def test_wrong_key_fails_without_result_marker(self) -> None:
        wrong_key = "wrong-key-value-999"
        proc, _cwd = self.run_agent("请只回复 OK。", key=wrong_key)
        self.assertNotEqual(proc.returncode, 0)
        stdout = proc.stdout.decode("utf-8")
        stderr = proc.stderr.decode("utf-8", errors="replace")
        self.assertEqual(stdout, "")
        self.assertNotIn("<hb_result>", stdout)
        self.assertIn("HTTP 401", stderr)
        self.assertNotIn(wrong_key, stderr)

    def test_trace_directory_inside_workspace_is_rejected(self) -> None:
        cwd = self.make_workdir()
        inside = cwd / "traces"
        proc, cwd = self.run_agent(
            "请只回复 OK，不要创建任何文件。",
            cwd=cwd,
            extra_env={"HB_TRACE_DIR": str(inside)},
        )
        result, _stdout, _stderr = self.assert_success(proc, cwd)
        self.assertFalse(inside.exists())
        self.assertNotIn(
            cwd.resolve(),
            Path(result["trace"]).resolve().parents,
        )


if __name__ == "__main__":
    unittest.main()
