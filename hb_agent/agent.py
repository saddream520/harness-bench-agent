from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Callable

from .attachments import build_initial_content
from .context import ContextPolicy, compact_messages, estimate_messages_tokens
from .contract import build_result, parse_structured_final
from .evidence import (
    answer_needs_commitment_review,
    arbitrate_final_answer,
    commitment_review_enabled,
)
from .llm import ContextOverflowError, LLMClient, ModelError
from .prompt import build_system_prompt, initial_user_message
from .tools import (
    ToolError,
    Toolbox,
    auto_output_candidates,
    snapshot_files,
)
from .tool_registry import tool_names
from .trace import TraceWriter
from .workspace_guard import WorkspaceGuard


class AgentRunError(Exception):
    pass


def _env_float(name: str, default: float, low: float, high: float) -> float:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return max(low, min(value, high))


def _extract_content(message: dict[str, Any]) -> str:
    content = message.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif isinstance(part, dict):
                text = part.get("text")
                if isinstance(text, str):
                    parts.append(text)
        return "\n".join(parts)
    if content is None:
        return ""
    return str(content)


def _normalize_tool_call(
    raw: Any,
    step: int,
    index: int,
) -> tuple[dict[str, Any], str, str, dict[str, Any] | None, str | None]:
    """Return a safe assistant tool_call, name, id, args, parse error."""
    if not isinstance(raw, dict):
        call_id = f"call_{step}_{index}"
        normalized = {
            "id": call_id,
            "type": "function",
            "function": {"name": "unknown", "arguments": "{}"},
        }
        return normalized, "unknown", call_id, {}, "工具调用不是 JSON 对象"

    call_id = raw.get("id")
    if not isinstance(call_id, str) or not call_id:
        call_id = f"call_{step}_{index}"
    function = raw.get("function")
    if not isinstance(function, dict):
        function = {}
    name = function.get("name")
    if not isinstance(name, str) or not name:
        name = "unknown"
    raw_arguments = function.get("arguments")
    args, parse_error = _parse_arguments(raw_arguments)
    if isinstance(raw_arguments, str):
        normalized_arguments: Any = raw_arguments
    elif raw_arguments is None:
        normalized_arguments = "{}"
    else:
        normalized_arguments = json.dumps(
            raw_arguments,
            ensure_ascii=False,
        )
    normalized = {
        "id": call_id,
        "type": "function",
        "function": {
            "name": name,
            "arguments": normalized_arguments,
        },
    }
    return normalized, name, call_id, args, parse_error


def _parse_arguments(raw: Any) -> tuple[dict[str, Any], str | None]:
    if raw is None or raw == "":
        return {}, None
    if isinstance(raw, dict):
        return raw, None
    if isinstance(raw, str):
        try:
            value = json.loads(raw)
        except json.JSONDecodeError as exc:
            return {}, f"参数不是合法 JSON: {exc}"
        if not isinstance(value, dict):
            return {}, "参数必须是 JSON 对象"
        return value, None
    return {}, "参数必须是 JSON 对象"


def _trace_arguments(
    raw_args: dict[str, Any] | None,
    parse_error: str | None,
) -> dict[str, Any]:
    if raw_args:
        return raw_args
    return {"_error": parse_error} if parse_error else {}


class Agent:
    def __init__(
        self,
        *,
        prompt: str,
        llm: LLMClient,
        trace: TraceWriter,
        toolbox: Toolbox,
        max_steps: int | None = None,
        log: Callable[[str], None] | None = None,
        time_budget: float | None = None,
        final_reserve: float | None = None,
        clock: Callable[[], float] | None = None,
        context_policy: ContextPolicy | None = None,
        system_prompt: str | None = None,
        tool_schemas: list[dict[str, Any]] | None = None,
    ) -> None:
        self.prompt = prompt
        self.llm = llm
        self.trace = trace
        self.toolbox = toolbox
        self.cwd = toolbox.cwd
        self._tool_schemas_override = tool_schemas
        self.log = log or (lambda _message: None)
        self._clock = clock or time.monotonic
        self._started_at = self._clock()
        self.context = context_policy or ContextPolicy.from_env()
        if time_budget is None:
            time_budget = _env_float(
                "HB_TIME_BUDGET",
                165.0,
                30.0,
                600.0,
            )
        if final_reserve is None:
            final_reserve = _env_float(
                "HB_FINAL_RESERVE",
                30.0,
                5.0,
                120.0,
            )
        self.time_budget = max(5.0, float(time_budget))
        self.final_reserve = max(
            2.0,
            min(float(final_reserve), self.time_budget - 3.0),
        )
        self.deadline = self._started_at + self.time_budget
        self.final_deadline = self.deadline - self.final_reserve
        deadline_setter = getattr(self.toolbox, "set_deadline", None)
        if callable(deadline_setter):
            deadline_setter(self.final_deadline)
        initial_content = build_initial_content(
            initial_user_message(prompt),
            self.log,
        )
        if max_steps is None:
            env_steps = os.environ.get("HB_MAX_STEPS", "40")
            try:
                max_steps = max(1, min(int(env_steps), 200))
            except ValueError:
                max_steps = 40
        self.max_steps = max(1, min(int(max_steps), 200))
        if system_prompt is None:
            platform_guidance = ""
            registry = getattr(toolbox, "platform_registry", None)
            builder = getattr(registry, "prompt_guidance", None)
            if callable(builder):
                platform_guidance = builder()
            system_prompt = build_system_prompt(platform_guidance)
        self.messages: list[dict[str, Any]] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": initial_content},
        ]
        self._guard = WorkspaceGuard(self.cwd)
        self.before = snapshot_files(self.cwd, self._guard)
        self._captured: dict[str, Any] | None = None
        self._captured_by: str | None = None
        self._last_plain_answer = ""
        self._nudges = 0
        self._commitment_reviewed = False

    def _remaining_to_final(self) -> float:
        return self.final_deadline - self._clock()

    def _remaining_to_deadline(self) -> float:
        return self.deadline - self._clock()

    def _tool_schemas(self) -> list[dict[str, Any]]:
        if self._tool_schemas_override is not None:
            return self._tool_schemas_override
        getter = getattr(self.toolbox, "tool_schemas", None)
        if callable(getter):
            return getter()
        raise RuntimeError(
            "toolbox 未提供 tool_schemas()，且 Agent 未显式传入 tool_schemas"
        )

    def _finish_only_schemas(self) -> list[dict[str, Any]]:
        return [
            schema
            for schema in self._tool_schemas()
            if schema.get("function", {}).get("name") == "finish"
        ]

    def _fit_context(
        self,
        target_tokens: int | None = None,
    ) -> tuple[int, int, int]:
        before = estimate_messages_tokens(self.messages)
        target = (
            self.context.target_tokens
            if target_tokens is None
            else max(1, int(target_tokens))
        )
        if target_tokens is None and before <= self.context.token_limit:
            return 0, before, before
        changed, after = compact_messages(
            self.messages,
            target,
            keep_recent=self.context.keep_recent_tool_messages,
        )
        if changed:
            self.log(
                f"[上下文] 估算 {before} → {after} tokens，"
                f"压缩 {changed} 条历史消息"
            )
        return changed, before, after

    def _chat_with_context(
        self,
        *,
        deadline: float | None,
        timeout: float | None = None,
        max_attempts: int = 3,
        step: int | None = None,
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        self._fit_context()
        recovery_attempts = 0
        while True:
            try:
                return self.llm.chat(
                    self.messages,
                    self._tool_schemas() if tools is None else tools,
                    timeout=timeout,
                    deadline=deadline,
                    max_attempts=max_attempts if recovery_attempts == 0 else 1,
                )
            except ContextOverflowError:
                recovery_attempts += 1
                if recovery_attempts > 2:
                    raise
                if deadline is not None and deadline - self._clock() <= 1.0:
                    raise
                before = estimate_messages_tokens(self.messages)
                target = self.context.overflow_target(before)
                changed, _, after = self._fit_context(target)
                if not changed:
                    raise
                prefix = f"[step {step}] " if step is not None else ""
                self.log(
                    f"{prefix}上下文超限，压缩历史后重试（估算 {before} → "
                    f"{after} tokens）"
                )

    def _auto_candidates(self) -> list[tuple[Path, str]]:
        return auto_output_candidates(
            self.before,
            self.cwd,
            self.toolbox.written,
            self._guard,
        )

    def _apply_commitment_review(self, answer_text: str) -> str:
        if self._commitment_reviewed or not commitment_review_enabled():
            return answer_text
        if not answer_needs_commitment_review(answer_text):
            return answer_text
        self._commitment_reviewed = True
        remaining = self._remaining_to_deadline()
        if remaining <= 4.0:
            self.log("最终答案草稿过度保守，但剩余时间不足，跳过证据仲裁")
            return answer_text
        timeout = min(20.0, max(1.0, remaining - 1.0))
        self.log("检测到最终答案草稿过度保守，启动证据仲裁与结论承诺审查")
        result = arbitrate_final_answer(
            self.llm,
            self.messages,
            answer_text,
            timeout=timeout,
            deadline=self.deadline - 0.5,
        )
        decision = str(result.get("decision", "")).lower()
        if decision == "commit":
            answer = str(result.get("answer", "")).strip()
            if answer:
                self.log("证据仲裁已提交结论先行的最终答案")
                return answer
        if decision == "abstain":
            self.log("证据仲裁认为缺少足够证据，保留原回答")
        else:
            reason = str(result.get("reason", ""))
            safe_reason = self.trace.redactor.text(reason)[:300]
            self.log(f"证据仲裁未产生可用结果，保留原回答: {safe_reason}")
        return answer_text

    def _finish(
        self,
        args: dict[str, Any],
        *,
        allow_review: bool = True,
    ) -> dict[str, Any]:
        answer = args.get("answer")
        outputs = args.get("outputs")
        if answer is None:
            answer_text = ""
        elif isinstance(answer, str):
            answer_text = answer
        else:
            answer_text = str(answer)
        if not isinstance(outputs, list):
            outputs = []
        if allow_review:
            answer_text = self._apply_commitment_review(answer_text)
        self._captured = {"answer": answer_text, "outputs": outputs}
        self._captured_by = "finish_tool"
        # Record the assistant's final message and the finish call.
        self.trace.assistant(answer_text)
        self.trace.tool(
            "finish",
            {"answer": answer_text, "outputs": outputs},
            "已接收最终结果",
        )
        return {"answer": answer_text, "outputs": outputs}

    def _capture_structured(self, parsed: dict[str, Any]) -> None:
        self._captured = {
            "answer": parsed.get("answer", ""),
            "outputs": parsed.get("outputs", []),
        }
        self._captured_by = "final_json"

    def _capture_forced_content(self, step: int, content: str) -> bool:
        text = content.strip()
        if not text:
            return False
        parsed = parse_structured_final(text)
        if parsed is not None:
            self._capture_structured(parsed)
            self.log(f"[step {step}] 强制收尾收到结构化最终回答")
        else:
            self._captured = {"answer": text, "outputs": []}
            self._captured_by = "forced_final_text"
            self.log(f"[step {step}] 时间预算内使用强制收尾文字回答")
        return True

    def _forced_finish(self, step: int) -> None:
        """Use the reserved time to make one model call for finalization."""
        if self._captured is not None:
            return
        remaining = self._remaining_to_deadline()
        if remaining <= 1.5:
            self.log(f"[step {step}] 时间预算已用尽，无法再进行模型收尾")
            return
        self.log(
            f"[step {step}] 时间预算接近上限（剩余约 {remaining:.0f} 秒），"
            "停止取数并发送强制收尾指令"
        )
        self.messages.append(
            {
                "role": "user",
                "content": (
                    "【程序强制收尾】本题时间预算即将耗尽，"
                    f"现在只剩约 {max(0, int(remaining))} 秒。"
                    "所有检索和执行工具均已停止。这是最后一次模型调用："
                    "必须立即调用 finish(answer, outputs) 提交简洁最终回答。"
                    "只能使用已有证据；无法确认的部分请如实简短说明，不要编造。"
                ),
            }
        )
        try:
            message = self._chat_with_context(
                timeout=max(1.0, remaining - 1.0),
                deadline=self.deadline - 0.5,
                max_attempts=1,
                step=step,
                tools=self._finish_only_schemas(),
            )
        except ModelError as exc:
            self.log(f"[step {step}] 强制收尾模型调用失败: {exc}")
            return
        content = _extract_content(message)
        if content.strip():
            self.trace.assistant(content)
            self._last_plain_answer = content.strip()
        tool_calls = message.get("tool_calls")
        if isinstance(tool_calls, list) and tool_calls:
            for index, raw_call in enumerate(tool_calls):
                _, name, call_id, args, parse_error = _normalize_tool_call(
                    raw_call,
                    step,
                    index,
                )
                if name == "finish" and parse_error is None:
                    self._finish(args, allow_review=False)
                    self.log(f"[step {step}] 时间预算内完成强制收尾")
                    return
                if name == "finish":
                    result = f"finish 参数错误: {parse_error}"
                    self.trace.tool(
                        "finish",
                        _trace_arguments(args, parse_error),
                        result,
                    )
                else:
                    result = (
                        "收尾阶段已忽略工具调用；请直接使用已有证据回答并调用 finish。"
                    )
                    self.trace.tool(name, args if isinstance(args, dict) else {}, result)
                self.messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call_id,
                        "content": result,
                    }
                )
            self.log(
                f"[step {step}] 强制收尾时模型仍请求工具，已忽略并尝试使用文字回答"
            )
            self._capture_forced_content(step, content)
            return
        if content.strip():
            self._capture_forced_content(step, content)
        else:
            self.log(f"[step {step}] 强制收尾未获得可用回答")

    def run(self) -> dict[str, Any]:
        self.trace.user(self.prompt)
        allowed_tools = tool_names(self._tool_schemas())
        for step in range(1, self.max_steps + 1):
            if self._remaining_to_final() <= 0:
                self.log(f"[step {step}] 进入收尾预留时间，停止取数")
                break
            if self._remaining_to_deadline() <= 2.0:
                self.log(f"[step {step}] 时间预算耗尽，停止执行")
                break
            try:
                message = self._chat_with_context(
                    deadline=self.final_deadline,
                    step=step,
                )
            except ModelError as exc:
                if self._remaining_to_final() <= 0 and self._remaining_to_deadline() > 2.0:
                    self.log(f"[step {step}] 正常模型调用失败且已进入收尾阶段: {exc}")
                    break
                raise AgentRunError(str(exc)) from exc

            content = _extract_content(message)
            if content:
                self.trace.assistant(content)
            if content.strip():
                self._last_plain_answer = content.strip()

            tool_calls = message.get("tool_calls")
            if not isinstance(tool_calls, list) or not tool_calls:
                parsed = parse_structured_final(content)
                if parsed is not None:
                    self._capture_structured(parsed)
                    self.log(f"[step {step}] 收到结构化最终回答")
                    break
                if not content.strip():
                    self.log(f"[step {step}] 模型返回空消息，要求其继续")
                else:
                    self.log(f"[step {step}] 模型未调用工具，要求其 finish")
                self.messages.append(
                    {
                        "role": "assistant",
                        "content": content,
                    }
                )
                if self._nudges < 2:
                    self._nudges += 1
                    self.messages.append(
                        {
                            "role": "user",
                            "content": (
                                "请继续。若任务已经完成，不要只输出纯文本，"
                                "请调用 finish(answer, outputs)；"
                                "否则请调用合适的工具继续完成任务。"
                            ),
                        }
                    )
                    continue
                answer = content.strip() or self._last_plain_answer
                if not answer:
                    answer = "任务已处理，但模型未返回有效文字回答。"
                self.trace.assistant(answer)
                self._captured = {"answer": answer, "outputs": []}
                self._captured_by = "plain_fallback"
                self.log(
                    f"[step {step}] 模型连续未调用 finish，"
                    "使用最后的文字回答收尾"
                )
                break

            normalized_calls: list[dict[str, Any]] = []
            parsed_calls: list[tuple[str, str, dict[str, Any], str | None]] = []
            for index, raw_call in enumerate(tool_calls):
                normalized, name, call_id, args, parse_error = (
                    _normalize_tool_call(raw_call, step, index)
                )
                normalized_calls.append(normalized)
                parsed_calls.append((name, call_id, args, parse_error))
            self.messages.append(
                {
                    "role": "assistant",
                    "content": content,
                    "tool_calls": normalized_calls,
                }
            )
            executed_calls = 0
            call_limit = self.context.max_tool_calls_per_step
            for name, call_id, args, parse_error in parsed_calls:
                if name == "finish" and parse_error is None:
                    self._finish(args)
                    self.log(f"[step {step}] finish 工具已接收最终结果")
                    break
                if executed_calls >= call_limit:
                    result = (
                        f"工具错误: 单轮最多执行 {call_limit} 个工具调用，"
                        "本调用未执行；请合并或减少调用后继续。"
                    )
                    self.trace.tool(
                        name,
                        _trace_arguments(args, parse_error)
                        if parse_error or name == "finish"
                        else (args if isinstance(args, dict) else {}),
                        result,
                    )
                    self.messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call_id,
                            "content": result,
                        }
                    )
                    continue
                executed_calls += 1
                if name == "finish":
                    result = f"finish 参数错误: {parse_error}"
                    self.trace.tool(
                        "finish",
                        _trace_arguments(args, parse_error),
                        result,
                    )
                    self.messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call_id,
                            "content": result,
                        }
                    )
                    continue
                if self._remaining_to_deadline() <= 2.0:
                    result = "工具错误: 时间预算耗尽，未执行该调用"
                    self.trace.tool(name, args, result)
                    self.messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call_id,
                            "content": result,
                        }
                    )
                    continue
                if parse_error:
                    result = f"工具参数错误: {parse_error}"
                    self.trace.tool(
                        name,
                        _trace_arguments(args, parse_error),
                        result,
                    )
                elif name not in allowed_tools:
                    result = f"未知工具: {name}"
                    self.trace.tool(name, args, result)
                else:
                    tool_started = self._clock()
                    try:
                        result = self.toolbox.execute(name, args)
                    except ToolError as exc:
                        result = f"工具错误: {exc}"
                    except Exception as exc:
                        result = f"工具执行异常: {type(exc).__name__}: {exc}"
                    elapsed = self._clock() - tool_started
                    self.trace.tool(name, args, result)
                    self.log(f"[step {step}] 工具 {name} 完成（{elapsed:.1f}s）")
                self.messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call_id,
                        "content": result,
                    }
                )
                if self._remaining_to_final() <= 20.0:
                    self.messages[-1]["content"] += (
                        "\n\n（程序提示：距强制收尾约 "
                        f"{max(0, int(self._remaining_to_final()))} 秒。"
                        "请立即基于已有证据调用 finish(answer, outputs)，"
                        "不要再调用检索或执行工具。）"
                    )
                if name not in {"finish", "unknown"} and parse_error:
                    self.log(f"[step {step}] 工具 {name} 完成")
            if self._captured is not None:
                break

        if self._captured is None:
            final_step = max(1, step) if "step" in locals() else 1
            if self._remaining_to_deadline() > 2.0:
                self._forced_finish(final_step)
        if self._captured is None:
            answer = self._last_plain_answer
            if not answer.strip():
                answer = (
                    "任务未能在时间或步数限制内完成收尾，"
                    "以下是当前工作目录中已生成或修改的文件。"
                )
            self.trace.assistant(answer)
            self._captured = {"answer": answer, "outputs": []}
            self._captured_by = "fallback"
            self.log("达到时间/步数限制或模型未正常收尾，使用回退结果")

        result = build_result(
            answer=self._captured.get("answer", ""),
            outputs=self._captured.get("outputs", []),
            cwd=self.cwd,
            trace_path=self.trace.path,
            redactor=self.trace.redactor,
            auto_candidates=self._auto_candidates(),
        )
        return result
