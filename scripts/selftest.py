from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]

SCENARIOS: dict[str, tuple[str, str | None]] = {
    "hello": (
        "请创建一个 hello.txt 文件，内容写 hello world。",
        "hello.txt",
    ),
    "excel": (
        "请用 Python 生成一个销售数据 Excel 文件 sales.xlsx。",
        "sales.xlsx",
    ),
    "structured": (
        "请直接给出结构化 JSON 最终回答，不要调用工具。",
        None,
    ),
    "plain": (
        "请只回复 OK，不要创建任何文件。",
        None,
    ),
    "quoted": (
        '请只回复 "OK"，测试带空格、双引号和反斜杠 C:\\temp\\x\n'
        '第二行内容，以及结尾反斜杠\\',
        None,
    ),
    "plain_text": (
        "请只输出一段纯文本回答，不要调用工具。",
        None,
    ),
    "web": (
        "请联网搜索并核实：示例问题的答案是什么？（web_search 测试）",
        None,
    ),
    "image": (
        "图片测试：请查看 ![附件 1]({baseurl}/attachment.png) 并回答。",
        None,
    ),
    "history": (
        "历史统计测试：请计算截止到 2026-12-09 的测试累计值。",
        None,
    ),
    "commitment": (
        "结论承诺审查测试：请给出简短结论。",
        None,
    ),
    "platform": (
        "平台测试：请查看当前支持的平台能力。",
        None,
    ),
}


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _health(url: str) -> bool:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=0.5) as response:
            return response.status == 200
    except OSError:
        return False


def _extract_result(stdout: str) -> dict[str, Any]:
    start_marker = "<hb_result>"
    end_marker = "</hb_result>"
    if stdout.count(start_marker) != 1 or stdout.count(end_marker) != 1:
        raise AssertionError("stdout 中结果标记不唯一")
    start = stdout.index(start_marker)
    end = stdout.index(end_marker)
    if start != 0:
        raise AssertionError(
            f"结果标记前存在其他 stdout 输出: {stdout[:start]!r}"
        )
    if stdout[end + len(end_marker) :].strip():
        raise AssertionError(
            f"结果标记后存在其他 stdout 输出: "
            f"{stdout[end + len(end_marker):]!r}"
        )
    result = json.loads(stdout[start + len(start_marker) : end])
    if not isinstance(result, dict):
        raise AssertionError("结果不是 JSON 对象")
    return result


def _clean_env() -> dict[str, str]:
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
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    old_path = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(ROOT) + (
        os.pathsep + old_path if old_path else ""
    )
    return env


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run a local mock end-to-end self-test."
    )
    parser.add_argument(
        "--agent",
        default="",
        help="Agent 可执行文件路径；不传则使用当前 Python 的 -m hb_agent",
    )
    parser.add_argument(
        "--scenario",
        choices=sorted(SCENARIOS),
        default="hello",
    )
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--key", default="hb-test-key-123456")
    args = parser.parse_args()

    port = args.port or _free_port()
    baseurl = f"http://127.0.0.1:{port}"
    key = args.key
    prompt, expected_file = SCENARIOS[args.scenario]
    prompt = prompt.replace("{baseurl}", baseurl)
    env = _clean_env()
    if args.scenario == "web":
        env["HB_ANYSEARCH_URL"] = f"{baseurl}/anysearch"
        env["HB_JINA_READER_URL"] = f"{baseurl}/reader/"

    server = subprocess.Popen(
        [
            sys.executable,
            str(ROOT / "mock_server.py"),
            "--port",
            str(port),
            "--key",
            key,
        ],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    try:
        for _ in range(80):
            if server.poll() is not None:
                raise RuntimeError(
                    "mock_server 提前退出: "
                    + (server.stderr.read() if server.stderr else "")
                )
            if _health(f"{baseurl}/health"):
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("mock_server 启动超时")

        if args.agent:
            agent_path = Path(args.agent).resolve()
            if not agent_path.is_file():
                raise FileNotFoundError(f"Agent 不存在: {agent_path}")
            command = [str(agent_path)]
        else:
            command = [sys.executable, "-m", "hb_agent"]
        command.extend(
            [
                "--baseurl",
                baseurl,
                "--key",
                key,
                "prompt",
                prompt,
            ]
        )

        with tempfile.TemporaryDirectory(prefix="hb_selftest_") as workdir:
            proc = subprocess.run(
                command,
                cwd=workdir,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=180,
            )
            stdout = proc.stdout.decode("utf-8")
            stderr = proc.stderr.decode("utf-8", errors="replace")
            if proc.returncode != 0:
                raise AssertionError(
                    f"Agent 退出码 {proc.returncode}\nstderr:\n{stderr}"
                )
            result = _extract_result(stdout)
            if not isinstance(result.get("answer"), str) or not result["answer"].strip():
                raise AssertionError("answer 为空")
            if not isinstance(result.get("outputs"), list):
                raise AssertionError("outputs 不是数组")
            trace = Path(str(result.get("trace", "")))
            if not trace.is_absolute() or not trace.is_file():
                raise AssertionError(f"trace 不是绝对可读文件: {trace}")
            if trace.suffix.lower() != ".jsonl":
                raise AssertionError("trace 扩展名不是 .jsonl")
            work = Path(workdir)
            output_names = {
                Path(str(item.get("path", ""))).name
                for item in result["outputs"]
                if isinstance(item, dict)
            }
            if expected_file is not None:
                if not (work / expected_file).is_file():
                    raise AssertionError(f"未生成文件: {expected_file}")
                if expected_file not in output_names:
                    raise AssertionError(
                        f"outputs 未列出 {expected_file}: {result['outputs']}"
                    )
            else:
                if result["outputs"]:
                    raise AssertionError(
                        f"此场景不应输出文件: {result['outputs']}"
                    )
            if key in stdout or key in stderr or key in trace.read_text("utf-8"):
                raise AssertionError("输出中泄露了 key")
            if args.scenario == "structured" and result["answer"] != "结构化最终回答完成。":
                raise AssertionError(f"结构化回答不正确: {result['answer']}")
            if args.scenario == "web":
                if "42" not in result["answer"]:
                    raise AssertionError(f"联网回答不正确: {result['answer']}")
                tool_names = set()
                for line in trace.read_text("utf-8").splitlines():
                    record = json.loads(line)
                    if record.get("role") == "tool":
                        tool_names.add(record.get("name"))
                if not {"web_search", "web_fetch"} <= tool_names:
                    raise AssertionError(f"联网工具未全部调用: {tool_names}")
            if args.scenario == "image":
                if result["answer"] != "image-ok":
                    raise AssertionError(
                        f"图片未以多模态内容送达模型: {result['answer']}"
                    )
                first_line = trace.read_text("utf-8").splitlines()[0]
                if "/attachment.png" not in first_line:
                    raise AssertionError("trace 中的原始附件链接未被保留")
            if args.scenario == "history":
                if "100" not in result["answer"]:
                    raise AssertionError(
                        f"历史统计回答不正确: {result['answer']}"
                    )
                tool_names = set()
                for line in trace.read_text("utf-8").splitlines():
                    record = json.loads(line)
                    if record.get("role") == "tool":
                        tool_names.add(record.get("name"))
                if "history" not in tool_names:
                    raise AssertionError(f"history 工具未被调用: {tool_names}")
            if args.scenario == "commitment":
                if "本科" not in result["answer"]:
                    raise AssertionError(
                        f"结论承诺审查未替换保守草稿: {result['answer']}"
                    )
                if result["answer"].lstrip().startswith("未能确证"):
                    raise AssertionError("最终答案仍以保守措辞开头")
            if args.scenario == "platform":
                if "平台能力测试通过" not in result["answer"]:
                    raise AssertionError(
                        f"平台能力回答不正确: {result['answer']}"
                    )
                tool_names = set()
                for line in trace.read_text("utf-8").splitlines():
                    record = json.loads(line)
                    if record.get("role") == "tool":
                        tool_names.add(record.get("name"))
                if "platform" not in tool_names:
                    raise AssertionError(f"platform 工具未被调用: {tool_names}")
            print(f"SELFTEST OK scenario={args.scenario}")
            print(f"answer={result['answer']}")
            print(f"outputs={result['outputs']}")
            print(f"trace={trace}")
        return 0
    except Exception as exc:
        print(f"SELFTEST FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        if server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
