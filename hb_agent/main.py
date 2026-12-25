from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

from .agent import Agent, AgentRunError
from .cli import CliError, USAGE, parse_cli
from .llm import LLMClient
from .redact import Redactor, secrets_from_proxy_env, secrets_from_url
from .runtime import build_runtime
from .time_policy import TimePolicy, detect_task_kind
from .trace import TraceWriter, validate_trace_file


def _utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def _trace_directory(cwd: Path | None = None) -> Path:
    """Keep trace files out of the agent task workspace by default."""
    configured = os.environ.get("HB_TRACE_DIR", "").strip()
    if configured:
        try:
            candidate = Path(configured).expanduser().resolve()
            if cwd is not None:
                workspace = cwd.resolve()
                if candidate == workspace or workspace in candidate.parents:
                    raise ValueError("trace 目录不能位于任务工作目录内")
            return candidate
        except (OSError, RuntimeError, ValueError):
            pass
    return (Path(tempfile.gettempdir()) / "hb_agent_traces").resolve()


def _make_trace(cwd: Path, redactor: Redactor) -> TraceWriter:
    try:
        return TraceWriter(_trace_directory(cwd), redactor)
    except OSError:
        fallback = Path(tempfile.gettempdir()) / "hb_agent_traces_fallback"
        return TraceWriter(fallback.resolve(), redactor)


def main(argv: list[str] | None = None) -> int:
    _utf8_console()
    if argv is None:
        argv = sys.argv[1:]
    try:
        args = parse_cli(argv)
    except CliError as exc:
        print(f"参数错误: {exc}", file=sys.stderr)
        print(USAGE, file=sys.stderr)
        return 2

    cwd = Path.cwd().resolve()
    redactor = Redactor(
        [
            args.key,
            *secrets_from_url(args.baseurl),
            *secrets_from_proxy_env(),
        ]
    )

    def log(message: str) -> None:
        print(redactor.text(message), file=sys.stderr, flush=True)

    trace: TraceWriter | None = None
    try:
        trace = _make_trace(cwd, redactor)
        llm = LLMClient(args.baseurl, args.key, redactor)
        time_policy = TimePolicy.resolve(
            task_kind=detect_task_kind(args.prompt),
        )
        runtime = build_runtime(cwd, time_policy=time_policy)
        log(
            "运行清单: "
            + json.dumps(
                runtime.manifest,
                ensure_ascii=False,
                separators=(",", ":"),
            )
        )
        agent = Agent(
            prompt=args.prompt,
            llm=llm,
            trace=trace,
            toolbox=runtime.toolbox,
            system_prompt=runtime.system_prompt,
            tool_schemas=runtime.tool_schemas,
            log=log,
            time_policy=runtime.time_policy,
            completion_gate=runtime.completion_gate,
        )
        result = agent.run()
    except AgentRunError as exc:
        log(f"任务失败: {exc}")
        return 1
    except Exception as exc:
        log(f"程序异常: {type(exc).__name__}: {exc}")
        return 1
    finally:
        if trace is not None:
            trace.close()

    try:
        validate_trace_file(trace.path)
    except (OSError, ValueError) as exc:
        log(f"轨迹自检失败: {exc}")
        return 1

    try:
        json_text = json.dumps(
            result,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        # Never allow an extra result marker inside the payload.
        json_text = json_text.replace("<hb_result>", "&lt;hb_result&gt;")
        json_text = json_text.replace("</hb_result>", "&lt;/hb_result&gt;")
    except (TypeError, ValueError) as exc:
        log(f"结果序列化失败: {exc}")
        return 1

    sys.stdout.write(f"<hb_result>{json_text}</hb_result>\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
