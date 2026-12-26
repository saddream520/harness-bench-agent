from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Callable

from .attachments import build_initial_content
from .context import ContextPolicy, compact_messages, estimate_messages_tokens
from .contract import MAX_OUTPUTS, build_result, parse_structured_final
from .evidence import (
    answer_needs_commitment_review,
    arbitrate_final_answer,
    commitment_review_enabled,
)
from .llm import ContextOverflowError, LLMClient, ModelError
from .loop_guard import LoopGuard
from .prompt import build_system_prompt, initial_user_message
from .output_verifier import required_output_paths
from .tools import (
    ToolError,
    Toolbox,
    auto_output_candidates,
    snapshot_files,
)
from .tool_registry import tool_names
from .time_policy import TimePolicy, detect_task_kind
from .trace import TraceWriter
from .verification import (
    CompletionGate,
    EvidenceLedger,
    GateReport,
    normalize_finish_status,
)
from .workspace_guard import WorkspaceGuard


class AgentRunError(Exception):
    pass


class FinishGateRejected(Exception):
    """The model's finish payload did not pass the runtime completion gate."""

    def __init__(self, report: GateReport) -> None:
        self.report = report
        super().__init__(report.failure_text or "finish 未通过程序验收")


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
        time_policy: TimePolicy | None = None,
        clock: Callable[[], float] | None = None,
        context_policy: ContextPolicy | None = None,
        system_prompt: str | None = None,
        tool_schemas: list[dict[str, Any]] | None = None,
        completion_gate: CompletionGate | None = None,
        loop_guard: LoopGuard | None = None,
        stall_grace_steps: int | None = None,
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
        policy = time_policy or TimePolicy.resolve(
            time_budget=time_budget,
            final_reserve=final_reserve,
            task_kind=detect_task_kind(prompt),
        )
        self._apply_time_policy(policy)
        self._initial_time_guidance = self._time_status_text()
        initial_content = build_initial_content(
            initial_user_message(prompt, time_guidance=self._initial_time_guidance),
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
        self.completion_gate = completion_gate or CompletionGate()
        self.ledger = EvidenceLedger()
        self.loop_guard = loop_guard or LoopGuard.from_environment()
        if stall_grace_steps is None:
            try:
                stall_grace_steps = int(
                    os.environ.get("HB_STALL_GRACE_STEPS", "2")
                )
            except ValueError:
                stall_grace_steps = 2
        self.stall_grace_steps = max(0, min(int(stall_grace_steps), 10))
        self._stall_grace_warned = False
        self._stall_grace_remaining = 0
        self._last_rejected_answer: dict[str, Any] | None = None
        self._model_errors = 0
        self._last_model_error = ""

    def _remaining_to_final(self) -> float:
        return self.final_deadline - self._clock()

    def _remaining_to_deadline(self) -> float:
        return self.deadline - self._clock()

    def _final_safety_window(self) -> float:
        """Seconds before the hard deadline reserved for the last-resort path.

        The advisory submission point (`final_deadline`) stays fully under the
        agent's control.  This smaller window is only a hard safety net so a
        run that ignores every reminder can still try one finish-only salvage
        call before the process loses its total budget.
        """
        return min(
            self.final_reserve,
            max(2.5, min(5.0, self.final_reserve / 2.0)),
        )

    def _normal_execution_deadline(self) -> float:
        """Latest time normal model/tool calls may consume.

        The remaining safety window belongs exclusively to finalization, so a
        slow normal tool or request cannot consume the last salvage attempt.
        """
        return self.deadline - self._final_safety_window()

    def _time_status_text(self) -> str:
        """Render a truthful, model-facing time status from the runtime clock."""
        now = self._clock()
        remaining_hard = max(0.0, self.deadline - now)
        remaining_recommended = max(0.0, self.final_deadline - now)
        elapsed = max(0.0, min(now, self.deadline) - self._started_at)
        head = (
            "【运行时·时间状态】"
            f"profile={self.time_profile}；总预算 {self.time_budget:g} 秒，"
            f"已用约 {elapsed:.1f} 秒。"
        )
        submit_point = (
            f"建议提交时刻设在硬截止前约 {self.final_reserve:g} 秒"
        )
        if remaining_hard <= self._final_safety_window():
            return head + (
                f"硬截止仅剩约 {remaining_hard:.1f} 秒，已进入最后安全兜底窗口。"
                "请立即基于已有证据调用 finish；"
                "如果还有未验证缺口，请如实以 status=partial 提交。"
            )
        if remaining_recommended <= 0:
            return head + (
                f"已到建议提交时刻（即硬截止前约 {self.final_reserve:g} 秒；"
                f"当前硬截止还剩约 {remaining_hard:.1f} 秒）。"
                "时间由你自主管理："
                "建议现在停止开启新的低价值探索，优先整理并主动调用 finish；"
                "尚未验证的部分请如实以 status=partial 提交。"
                "程序不会仅因为到了这个建议时刻就强制收尾。"
            )
        return head + (
            f"{submit_point}（当前距该时刻约 {remaining_recommended:.1f} 秒）；"
            f"硬截止还剩约 {remaining_hard:.1f} 秒。"
            "时间由你自主管理：请结合任务进度、验证需求和收尾成本规划节奏，"
            "临近建议提交时刻主动收敛并调用 finish；"
            "不要等程序提醒，也不要在临近硬截止时才开始整理。"
        )

    def _refresh_time_status(self) -> None:
        """Replace the previous runtime-generated status with a fresh one.

        Keep this as a standalone user message rather than editing tool
        results: tool payloads may be JSON that the model parses, and changing
        them would break the tool-result contract.  The initial status is
        removed from the task message (including its multimodal text part) so
        older numbers cannot compete with the latest observation.
        """
        prefix = "【运行时·时间状态】"
        fresh = self._time_status_text()
        old_initial = self._initial_time_guidance
        kept: list[dict[str, Any]] = []
        for message in self.messages:
            if message.get("role") != "user":
                kept.append(message)
                continue
            content = message.get("content")
            if isinstance(content, str):
                if content.startswith(prefix):
                    continue
                if old_initial and old_initial in content:
                    message = {
                        **message,
                        "content": content.replace(old_initial, "", 1),
                    }
            elif isinstance(content, list):
                parts: list[Any] = []
                changed = False
                for part in content:
                    if (
                        isinstance(part, dict)
                        and part.get("type") == "text"
                        and isinstance(part.get("text"), str)
                        and old_initial in part["text"]
                    ):
                        parts.append(
                            {
                                **part,
                                "text": part["text"].replace(old_initial, "", 1),
                            }
                        )
                        changed = True
                    else:
                        parts.append(part)
                if changed:
                    message = {**message, "content": parts}
            kept.append(message)
        self.messages = kept
        self.messages.append({"role": "user", "content": fresh})

    def _apply_time_policy(self, policy: TimePolicy) -> None:
        self.time_policy = policy
        self.time_profile = policy.profile
        self.time_budget = policy.time_budget
        self.final_reserve = policy.final_reserve
        self.deadline = self._started_at + self.time_budget
        self.final_deadline = self.deadline - self.final_reserve
        deadline_setter = getattr(self.toolbox, "set_deadline", None)
        if callable(deadline_setter):
            # Normal tools may continue past the advisory submission point,
            # but cannot consume the final safety window.
            deadline_setter(self._normal_execution_deadline())

    def _runtime_time_metadata(self) -> dict[str, Any]:
        return {
            "profile": self.time_profile,
            "budget_seconds": self.time_budget,
            "final_reserve_seconds": self.final_reserve,
            "remaining_seconds": round(
                max(0.0, self._remaining_to_deadline()),
                1,
            ),
        }

    def _after_load_skill(self, args: dict[str, Any], result: str) -> str:
        """Extend a cryptanalysis budget once its skill is actually loaded."""
        skill_name = args.get("name")
        if isinstance(skill_name, str):
            extended = self.time_policy.extended_for_skill(skill_name)
            if extended is not None:
                previous_budget = self.time_budget
                previous_reserve = self.final_reserve
                self._apply_time_policy(extended)
                self.log(
                    f"[time] 加载技能 {skill_name} 后调整时间预算："
                    f"{previous_budget:g}s/{previous_reserve:g}s -> "
                    f"{self.time_budget:g}s/{self.final_reserve:g}s"
                )
        try:
            payload = json.loads(result)
        except (TypeError, ValueError):
            return result
        if not isinstance(payload, dict):
            return result
        payload["runtime_time"] = self._runtime_time_metadata()
        return json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
        )

    def _remember_plain_answer(self, content: str) -> None:
        text = content.strip()
        if not text:
            return
        self._last_plain_answer = text
        self._last_rejected_answer = None

    def _stall_grace_exhausted(self, step: int, stalled: int) -> bool:
        """Return True when a no-progress state should force finalization.

        The first no-progress threshold opens a warning-and-repair window
        instead of immediately cutting off tool access.  The guard still
        bounds the window so an unproductive run cannot grow without limit.
        """
        if stalled < self.loop_guard.max_stalled_steps:
            return False
        if not self._stall_grace_warned and self.stall_grace_steps > 0:
            self._stall_grace_warned = True
            self._stall_grace_remaining = self.stall_grace_steps
            self.log(
                f"[step {step}] 连续 {stalled} 步没有产生新的工具结果，"
                f"进入软收尾缓冲（最多再给 {self.stall_grace_steps} 步整理）"
            )
            self.messages.append(
                {
                    "role": "user",
                    "content": (
                        "【程序软收尾缓冲】检测到连续多步工具调用没有产生新的结果。"
                        f"现在给你最多 {self.stall_grace_steps} 步缓冲："
                        "不要再重复旧路线；优先利用已有结果生成可重放的 proof，"
                        "或明确写出 partial/无法验证的缺口后调用 finish。"
                    ),
                }
            )
            return False
        if self._stall_grace_remaining > 0:
            self._stall_grace_remaining -= 1
            if self._stall_grace_remaining > 0:
                self.log(
                    f"[step {step}] 软收尾缓冲继续，"
                    f"剩余 {self._stall_grace_remaining} 步"
                )
                return False
        self.log(
            f"[step {step}] 连续 {stalled} 步没有产生新的工具结果，"
            "停止继续取数"
        )
        return True

    @staticmethod
    def _unverified_fallback_answer(answer: str, report: GateReport) -> str:
        detail = report.failure_text.strip()
        if len(detail) > 1600:
            detail = detail[:1600].rstrip() + "…"
        candidate = answer.strip()
        if len(candidate) > 2400:
            candidate = candidate[:2400].rstrip() + "…"
        parts = ["本次未能交付经过程序验收的最终答案（partial/未验证）。"]
        if detail:
            parts.append(f"最后一次收尾未通过验收：\n{detail}")
        if candidate:
            parts.append(
                "保留的最后候选（未验证，不可当作已证明的精确结论）：\n"
                + candidate
            )
        return "\n\n".join(parts)

    @staticmethod
    def _no_answer_fallback_answer() -> str:
        return (
            "任务未能在时间或步数限制内完成收尾，未获得可交付的答案（partial）。"
            "最后一次 finish 未通过程序验收或没有形成最终回答；"
            "请查看运行轨迹中的缺口。"
        )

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

    def _apply_commitment_review(
        self,
        answer_text: str,
        status: Any = None,
    ) -> str:
        # An explicit partial is a deliberate, limited answer.  Evidence
        # arbitration must not launch a second no-tool LLM call that can turn
        # it into an unverified confident conclusion.
        if normalize_finish_status(status) == "partial":
            return answer_text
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

    def _completion_report(
        self,
        answer: str,
        outputs: list[Any],
        *,
        status: Any = None,
    ) -> GateReport:
        return self.completion_gate.check(
            prompt=self.prompt,
            answer=answer,
            outputs=outputs,
            ledger=self.ledger,
            workspace=self.cwd,
            status=status,
        )

    def _merge_auto_outputs(
        self,
        outputs: Any,
        *,
        auto_fill_missing: bool = True,
    ) -> list[dict[str, Any]]:
        """Normalize model-listed outputs and optionally fill deliverable files on disk.

        Keeps `OutputVerifier` / `CompletionGate` itself strict (direct gate
        calls and unit tests are unchanged). When `auto_fill_missing` is False
        (the `finish` tool gate), missing required files are NOT injected so the
        gate's rejection feedback can instruct the model to write `result5.json`
        and list it explicitly. On final-result / fallback paths it is True so
        files actually written via `write_file` / `run_python` are never hidden
        behind `"outputs": []` when the model forgets to list them.
        Paths pointing to files inside `self.cwd` are normalized to relative
        POSIX paths so the verifier's relative-path rule is satisfied.
        """
        workspace = self.cwd.resolve()
        merged: list[dict[str, Any]] = []
        seen: set[str] = set()

        def _add_path(candidate: Path, description: str) -> None:
            try:
                resolved = candidate.resolve()
                rel = resolved.relative_to(workspace).as_posix()
            except (OSError, RuntimeError, ValueError):
                return
            if self._guard.is_protected(resolved) or not resolved.is_file():
                return
            key = rel.casefold()
            if key in seen:
                return
            seen.add(key)
            text = str(description or "").strip() or "本轮生成或修改的文件"
            merged.append({"path": rel, "content": text})

        raw_items = list(outputs) if isinstance(outputs, (list, tuple)) else []
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            raw_path = item.get("path")
            if not isinstance(raw_path, str) or not raw_path.strip():
                continue
            try:
                candidate = Path(os.path.expanduser(raw_path.strip()))
                if not candidate.is_absolute():
                    candidate = (workspace / candidate).resolve()
            except (OSError, RuntimeError, ValueError):
                continue
            _add_path(candidate, item.get("content"))

        if auto_fill_missing:
            for required in required_output_paths(self.prompt):
                try:
                    _add_path(workspace / required, "题目要求的交付文件")
                except (TypeError, ValueError):
                    continue
            for path, description in self._auto_candidates():
                _add_path(path, description)
        return merged[:MAX_OUTPUTS]

    @staticmethod
    def _gate_rejection_message(
        report: GateReport,
        prefix: str = "finish 未通过程序验收，以下结果尚未成为最终交付",
    ) -> str:
        failure = report.failure_text
        output_hint = ""
        if (
            "outputs" in failure
            or "交付文件" in failure
            or "文件不存在" in failure
            or "不可读" in failure
        ):
            output_hint = (
                "\n【交付文件修复要求】先用 write_file 或 run_python 在工作目录内真实生成"
                "题目要求的全部交付文件（例如 result5.json、验证脚本），确认文件存在且非空；"
                "再次调用 finish 时，在 outputs 中逐项传入 "
                '{"path": "相对工作目录的路径", "content": "非空文件简介"}，'
                "不要传绝对路径或盘符路径，也不要只把答案写在 answer 里而让 outputs 为空。"
            )
        message = f"{prefix}：\n{failure}"
        if len(message) > 4000:
            message = message[:4000].rstrip() + "\n…（验收详情过长，已截断）"
        return (
            message
            + output_hint
            + "\n请根据上述原因继续：补齐可独立重放的证据/proof 后重新 finish；"
            "若确实无法验证，请明确写出 partial 或“无法验证”并说明缺口，"
            "不要交付未经验证的精确答案或 flag。"
        )

    @staticmethod
    def _safe_partial_answer() -> str:
        return (
            "最终结论未通过程序验收，因此无法确认其可靠性，"
            "不能提供未经验证的精确结果（partial）。"
            "请查看运行轨迹中记录的缺口；需要可重放的证据或改走 partial 收尾。"
        )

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
        outputs = self._merge_auto_outputs(outputs, auto_fill_missing=False)
        status = normalize_finish_status(args.get("status"))
        report = self._completion_report(answer_text, outputs, status=status)
        if report.active:
            self.log(f"[验收] {report.summary}")
        if not report.passed:
            self._last_rejected_answer = {
                "answer": answer_text,
                "outputs": list(outputs),
                "report": report,
                "status": status,
            }
            raise FinishGateRejected(report)
        if allow_review and report.allow_commitment_review:
            reviewed = self._apply_commitment_review(answer_text, status=status)
            if reviewed != answer_text:
                reviewed_report = self._completion_report(
                    reviewed,
                    outputs,
                    status=status,
                )
                if reviewed_report.active:
                    self.log(f"[验收] 仲裁后 {reviewed_report.summary}")
                if reviewed_report.passed and not reviewed_report.partial:
                    answer_text = reviewed
                else:
                    self.log("证据仲裁改写未通过程序验收，保留原始草稿")
        self._captured = {"answer": answer_text, "outputs": outputs}
        if status is not None:
            self._captured["status"] = status
        self._captured_by = "finish_tool"
        # Record the assistant's final message and the finish call.
        self.trace.assistant(answer_text)
        self.trace.tool(
            "finish",
            {"answer": answer_text, "outputs": outputs, "status": status},
            "已接收最终结果",
        )
        return {"answer": answer_text, "outputs": outputs}

    def _capture_structured(self, parsed: dict[str, Any]) -> None:
        self._captured = {
            "answer": parsed.get("answer", ""),
            "outputs": self._merge_auto_outputs(parsed.get("outputs", [])),
        }
        status = normalize_finish_status(parsed.get("status"))
        if status is not None:
            self._captured["status"] = status
        self._captured_by = "final_json"

    def _capture_forced_content(self, step: int, content: str) -> bool:
        text = content.strip()
        if not text:
            return False
        parsed = parse_structured_final(text)
        if parsed is not None:
            answer = parsed.get("answer", "")
            outputs = parsed.get("outputs", [])
            if not isinstance(outputs, list):
                outputs = []
            status = normalize_finish_status(parsed.get("status"))
        else:
            answer = text
            outputs = []
            status = None
        outputs = self._merge_auto_outputs(outputs)
        report = self._completion_report(str(answer), outputs, status=status)
        if report.active:
            self.log(f"[step {step}] 强制收尾验收 {report.summary}")
        if not report.passed:
            self._last_rejected_answer = {
                "answer": str(answer),
                "outputs": list(outputs),
                "report": report,
                "status": status,
            }
            self.log(
                f"[step {step}] 强制收尾内容未通过程序验收: {report.failure_text}"
            )
            return False
        if parsed is not None:
            self._capture_structured(parsed)
            self.log(f"[step {step}] 强制收尾收到结构化最终回答")
        else:
            self._captured = {"answer": text, "outputs": outputs}
            if status is not None:
                self._captured["status"] = status
            self._captured_by = "forced_final_text"
            self.log(f"[step {step}] 时间预算内使用强制收尾文字回答")
        return True

    def _forced_finish(self, step: int, *, reason: str = "time") -> None:
        """Last-resort finalization for step/loop/model/end-of-budget stops."""
        if self._captured is not None:
            return
        remaining = self._remaining_to_deadline()
        if remaining <= 1.5:
            self.log(f"[step {step}] 时间预算已用尽，无法再进行模型收尾")
            return
        if reason == "loop":
            self.log(
                f"[step {step}] 连续多步没有产生新的工具结果，"
                "停止继续取数并进入强制收尾"
            )
            stop_reason = (
                "程序检测到连续多步工具调用没有产生新信息，已停止继续取数。"
            )
        elif reason == "steps":
            self.log(
                f"[step {step}] 已达到最大步数（{self.max_steps} 步），"
                "停止取数并进入强制收尾"
            )
            stop_reason = (
                f"本题的步数预算已用尽（最多 {self.max_steps} 步），"
                "程序已停止继续取数。"
            )
        elif reason == "model":
            self.log(
                f"[step {step}] 模型服务持续不可用，"
                "停止取数并进入强制收尾"
            )
            stop_reason = "模型服务持续不可用，程序已停止继续取数。"
        else:
            self.log(
                f"[step {step}] 已进入硬截止前的最后安全兜底窗口"
                f"（剩余约 {remaining:.0f} 秒），停止取数并请求最终提交"
            )
            stop_reason = (
                f"本题的自主时间管理阶段已经结束，硬截止前仅剩约 "
                f"{max(0, int(remaining))} 秒。"
                "程序已停止继续取数，进入最后的安全兜底。"
            )
        self.messages.append(
            {
                "role": "user",
                "content": (
                    ("【程序最后安全兜底】" if reason == "time" else "【程序强制收尾】")
                    + stop_reason
                    + "请立即调用 finish(answer, outputs) 提交简洁最终回答。"
                    "只能使用已有证据；无法确认的部分请如实简短说明，不要编造。"
                    "若验收未通过且时间预算仍允许，程序会再给一次修正机会。"
                ),
            }
        )
        for attempt in range(2):
            if attempt > 0:
                if self._remaining_to_deadline() <= 2.0:
                    break
                self.messages.append(
                    {
                        "role": "user",
                        "content": (
                            "【程序收尾修复】上一次收尾没有产生可通过验收的回答。"
                            "请只使用已有证据，立即调用 finish(answer, outputs) "
                            "提交修正后的回答；如果不能补齐可重放的 proof，"
                            "请明确写成 partial/未验证并删除未验证的 flag，"
                            "不要再次输出未经验证的精确结论。"
                        ),
                    }
                )
            remaining = self._remaining_to_deadline()
            if remaining <= 1.5:
                self.log(f"[step {step}] 收尾阶段时间不足，停止继续尝试")
                break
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
                self._remember_plain_answer(content)
            tool_calls = message.get("tool_calls")
            needs_repair = False
            recorded = False
            if isinstance(tool_calls, list) and tool_calls:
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
                recorded = True
                for name, call_id, args, parse_error in parsed_calls:
                    if name == "finish" and parse_error is None:
                        try:
                            self._finish(args, allow_review=False)
                        except FinishGateRejected as exc:
                            needs_repair = True
                            rejection = self._gate_rejection_message(
                                exc.report,
                                prefix="finish 未通过程序验收",
                            )
                            self.log(
                                f"[step {step}] 强制收尾的 finish 未通过程序验收: "
                                f"{exc.report.failure_text}"
                            )
                            self.trace.tool(
                                "finish",
                                _trace_arguments(args, parse_error),
                                rejection,
                            )
                            self.messages.append(
                                {
                                    "role": "tool",
                                    "tool_call_id": call_id,
                                    "content": rejection,
                                }
                            )
                        else:
                            self.log(f"[step {step}] 强制收尾完成")
                            return
                        continue
                    if name == "finish":
                        result = f"finish 参数错误: {parse_error}"
                        self.trace.tool(
                            "finish",
                            _trace_arguments(args, parse_error),
                            result,
                        )
                    else:
                        result = (
                            "收尾阶段已忽略工具调用；"
                            "请直接使用已有证据回答并调用 finish。"
                        )
                        self.trace.tool(
                            name,
                            args if isinstance(args, dict) else {},
                            result,
                        )
                    self.messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call_id,
                            "content": result,
                        }
                    )
                self.log(
                    f"[step {step}] 强制收尾时模型仍请求工具，"
                    "已忽略并尝试使用文字回答"
                )
            if content.strip():
                if self._capture_forced_content(step, content):
                    return
                needs_repair = True
            elif not tool_calls:
                self.log(f"[step {step}] 强制收尾未获得可用回答")
            if not needs_repair:
                return
            if not recorded and content.strip():
                self.messages.append({"role": "assistant", "content": content})
            if attempt == 0:
                self.log(
                    f"[step {step}] 强制收尾未通过验收，"
                    "剩余时间允许时进行一次收尾修复"
                )
        if self._captured is None:
            self.log(f"[step {step}] 强制收尾未通过验收，转入 fallback")

    def run(self) -> dict[str, Any]:
        self.trace.user(self.prompt)
        allowed_tools = tool_names(self._tool_schemas())
        forced_reason = "time"
        for step in range(1, self.max_steps + 1):
            if self._remaining_to_deadline() <= self._final_safety_window():
                self.log(
                    f"[step {step}] 已进入硬截止前的最后安全兜底窗口，"
                    "停止继续取数"
                )
                break
            if step > 1:
                self._refresh_time_status()
            try:
                message = self._chat_with_context(
                    deadline=self._normal_execution_deadline(),
                    step=step,
                )
            except ModelError as exc:
                # Authentication failures are hard configuration errors: callers
                # (and tests) expect non-zero exit and NO <hb_result> marker.
                if "HTTP 401" in str(exc) or "HTTP 403" in str(exc):
                    raise AgentRunError(str(exc)) from exc
                self._model_errors += 1
                self._last_model_error = str(exc)
                self.log(f"[step {step}] 模型调用失败（第 {self._model_errors} 次）: {exc}")
                if (
                    self._model_errors >= 2
                    or self._remaining_to_deadline() <= 4.0
                ):
                    self.log(
                        "模型服务持续不可用，转入 partial 兜底收尾并正常输出 <hb_result>"
                    )
                    forced_reason = "model"
                    break
                self.messages.append(
                    {
                        "role": "user",
                        "content": (
                            "（运行时提示：上一次模型请求遇到网关/配额错误。若你已有可交付结论，"
                            "请立即调用 finish；若有未验证缺口请用 status=partial 或说明缺口。）"
                        ),
                    }
                )
                continue

            content = _extract_content(message)
            if content:
                self.trace.assistant(content)
            if content.strip():
                self._remember_plain_answer(content)

            tool_calls = message.get("tool_calls")
            if not isinstance(tool_calls, list) or not tool_calls:
                parsed = parse_structured_final(content)
                if parsed is not None:
                    parsed_answer = str(parsed.get("answer", ""))
                    parsed_outputs = parsed.get("outputs", [])
                    if not isinstance(parsed_outputs, list):
                        parsed_outputs = []
                    parsed_status = normalize_finish_status(parsed.get("status"))
                    parsed["outputs"] = self._merge_auto_outputs(parsed_outputs)
                    report = self._completion_report(
                        parsed_answer,
                        parsed["outputs"],
                        status=parsed_status,
                    )
                    if report.active:
                        self.log(f"[step {step}] 结构化最终回答验收 {report.summary}")
                    if report.passed:
                        self._capture_structured(parsed)
                        self.log(f"[step {step}] 收到结构化最终回答")
                        break
                    self.log(
                        f"[step {step}] 结构化最终回答未通过程序验收: "
                        f"{report.failure_text}"
                    )
                    self.messages.append(
                        {"role": "assistant", "content": content}
                    )
                    self.messages.append(
                        {
                            "role": "user",
                            "content": self._gate_rejection_message(
                                report,
                                prefix=(
                                    "结构化最终回答未通过程序验收，"
                                    "该回答尚未成为最终交付"
                                ),
                            ),
                        }
                    )
                    stalled = self.loop_guard.note_step([])
                    if self._stall_grace_exhausted(step, stalled):
                        forced_reason = "loop"
                        break
                    continue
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
                plain_outputs = self._merge_auto_outputs([])
                report = self._completion_report(answer, plain_outputs)
                if report.active:
                    self.log(f"[step {step}] 纯文本收尾验收 {report.summary}")
                if report.passed:
                    captured_by = "plain_fallback"
                else:
                    self.log(
                        f"[step {step}] 纯文本收尾未通过程序验收: "
                        f"{report.failure_text}"
                    )
                    answer = self._safe_partial_answer()
                    captured_by = "plain_fallback_blocked"
                self.trace.assistant(answer)
                self._captured = {"answer": answer, "outputs": plain_outputs}
                self._captured_by = captured_by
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
            step_results: list[str] = []
            call_limit = self.context.max_tool_calls_per_step
            for call_index, (name, call_id, args, parse_error) in enumerate(
                parsed_calls
            ):
                if name == "finish" and parse_error is None:
                    try:
                        self._finish(args)
                    except FinishGateRejected as exc:
                        rejection = self._gate_rejection_message(exc.report)
                        self.log(
                            f"[step {step}] finish 未通过程序验收: "
                            f"{exc.report.failure_text}"
                        )
                        self.trace.tool(
                            "finish",
                            _trace_arguments(args, parse_error),
                            rejection,
                        )
                        self.messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": call_id,
                                "content": rejection,
                            }
                        )
                        pending = parsed_calls[call_index + 1 :]
                        for pname, pcid, pargs, pparse in pending:
                            pending_result = (
                                "工具错误: 同批次 finish 未通过程序验收，"
                                "该调用未执行；请根据验收反馈修正后重新 finish。"
                            )
                            self.trace.tool(
                                pname,
                                _trace_arguments(pargs, pparse)
                                if pparse or pname == "finish"
                                else (pargs if isinstance(pargs, dict) else {}),
                                pending_result,
                            )
                            self.messages.append(
                                {
                                    "role": "tool",
                                    "tool_call_id": pcid,
                                    "content": pending_result,
                                }
                            )
                        if pending:
                            self.log(
                                f"[step {step}] 已为 {len(pending)} 个未执行调用"
                                "补齐 tool 结果，保持消息协议完整"
                            )
                    else:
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
                if self._remaining_to_deadline() <= self._final_safety_window():
                    result = (
                        "工具错误: 已进入硬截止前的最后安全兜底窗口，"
                        "未执行该调用；请使用已有证据立即 finish"
                    )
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
                    blocked = self.loop_guard.check_call(name, args)
                    if blocked is not None:
                        result = blocked
                        self.trace.tool(name, args, result)
                        self.log(f"[step {step}] 拦截重复工具调用 {name}")
                    else:
                        tool_started = self._clock()
                        succeeded = True
                        try:
                            result = self.toolbox.execute(name, args)
                        except ToolError as exc:
                            result = f"工具错误: {exc}"
                            succeeded = False
                        except Exception as exc:
                            result = (
                                f"工具执行异常: {type(exc).__name__}: {exc}"
                            )
                            succeeded = False
                        elapsed = self._clock() - tool_started
                        if succeeded and name == "load_skill":
                            result = self._after_load_skill(args, result)
                        self.trace.tool(name, args, result)
                        self.log(
                            f"[step {step}] 工具 {name} 完成（{elapsed:.1f}s）"
                        )
                        self.ledger.record(
                            step=step,
                            call_id=call_id,
                            tool=name,
                            arguments=args,
                            result=result,
                            ok=succeeded,
                        )
                        step_results.append(result)
                self.messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call_id,
                        "content": result,
                    }
                )
                if name not in {"finish", "unknown"} and parse_error:
                    self.log(f"[step {step}] 工具 {name} 完成")
            if self._captured is not None:
                break
            stalled = self.loop_guard.note_step(step_results)
            if self._stall_grace_exhausted(step, stalled):
                forced_reason = "loop"
                break
        else:
            forced_reason = "steps"

        if self._captured is None:
            final_step = max(1, step) if "step" in locals() else 1
            if self._remaining_to_deadline() > 1.5:
                self._forced_finish(
                    final_step,
                    reason=forced_reason,
                )
        if self._captured is None:
            last_rejected = self._last_rejected_answer
            if (
                last_rejected is not None
                and str(last_rejected.get("answer", "")).strip()
            ):
                report = last_rejected["report"]
                answer = self._unverified_fallback_answer(
                    str(last_rejected["answer"]),
                    report,
                )
                self.log(
                    "[fallback] 保留最后未验证候选（partial）；"
                    f"验收摘要={report.summary}"
                )
                failure = report.failure_text.strip()
                if failure:
                    self.log(f"[fallback] 验收未通过: {failure[:500]}")
                captured_by = "fallback_unverified"
            else:
                answer = self._last_plain_answer.strip()
                if answer:
                    plain_outputs = self._merge_auto_outputs([])
                    report = self._completion_report(answer, plain_outputs)
                    if report.active:
                        self.log(f"[fallback] 验收 {report.summary}")
                    if report.passed:
                        captured_by = "fallback"
                    else:
                        failure = report.failure_text.strip()
                        if failure:
                            self.log(
                                f"[fallback] 回退回答未通过程序验收: "
                                f"{failure[:500]}"
                            )
                        answer = self._unverified_fallback_answer(answer, report)
                        captured_by = "fallback_unverified"
                else:
                    answer = self._no_answer_fallback_answer()
                    if self._last_model_error:
                        answer += (
                            " 模型服务在收尾前持续返回错误（如额度耗尽/网关异常），"
                            "未编造精确答案。"
                        )
                    self.log(
                        "[fallback] 未获得可交付回答，返回安全 partial"
                        "（不视为验收通过）"
                    )
                    captured_by = "fallback_no_answer"
            self.trace.assistant(answer)
            self._captured = {
                "answer": answer,
                "outputs": self._merge_auto_outputs([]),
            }
            self._captured_by = captured_by
            self.log("达到时间/步数限制或模型未正常收尾，使用回退结果")

        result = build_result(
            answer=self._captured.get("answer", ""),
            outputs=self._merge_auto_outputs(self._captured.get("outputs", [])),
            cwd=self.cwd,
            trace_path=self.trace.path,
            redactor=self.trace.redactor,
            auto_candidates=self._auto_candidates(),
        )
        return result
