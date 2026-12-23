from __future__ import annotations

import json
import os
from typing import Any

REVIEW_MARKER = "【程序：最终答案证据仲裁与结论承诺审查】"
_REVIEW_MARKER_TEXT = "最终答案证据仲裁与结论承诺审查"

_HEDGE_MARKERS = (
    "无法确认",
    "无法确定",
    "无法核实",
    "无法验证",
    "无法判断",
    "无法回答",
    "无法给出",
    "不能确认",
    "不能确定",
    "未能确认",
    "未能确证",
    "未能核实",
    "未能验证",
    "未能找到",
    "未能获取",
    "难以确认",
    "难以确定",
    "尚不能",
    "尚无可靠",
    "证据不足",
    "资料不足",
    "信息不足",
    "没有足够",
    "缺乏可靠",
    "不确定",
    "暂无法",
    "不能负责任",
    "unable to confirm",
    "unable to determine",
    "unable to verify",
    "unable to answer",
    "cannot confirm",
    "cannot determine",
    "cannot verify",
    "cannot answer",
    "can't confirm",
    "can't determine",
    "can't verify",
    "can't answer",
    "could not confirm",
    "could not determine",
    "could not verify",
    "not enough evidence",
    "insufficient evidence",
    "insufficient information",
    "uncertain",
    "unverified",
    "unconfirmed",
    "cannot be confirmed",
    "no reliable source",
    "no reliable evidence",
)

REVIEW_INSTRUCTIONS = (
    REVIEW_MARKER
    + "\n你刚才已经准备调用 finish 结束任务，但草稿答案开头呈现过度保守的措辞。"
    "现在没有工具可用，也不要继续检索；只能依据当前对话中已有的证据，"
    "做一次最终的证据仲裁与结论承诺审查。\n"
    "审查标准：\n"
    "1. 对齐问题要求的答案粒度：问学历、领域、数量、日期等，就按该粒度回答，"
    "不要擅自提高证明标准，也不要扩大到题目没有要求的属性。\n"
    "2. 把证据按“主体—属性—口径—时间”分桶：只有同主体、同属性、同口径的不同取值"
    "才构成冲突；同话题的后续演化、其他主体的传闻、转载重复等只是背景或干扰，"
    "不能当成否定最佳候选的反例。\n"
    "3. 原始 API/官方字段、可核对原文、可归属的直接报道或搜索摘要线索，以及由这些"
    "证据做出的确定性推断，都可以支持“最佳候选”。不要求两个独立来源，除非是时效数字、"
    "争议统计等高风险事实；来源不完美可以在答案中注明，但不等于没有候选。\n"
    "4. 只要存在明显占优的最佳候选，且没有同口径的竞争取值，就必须 decision=commit："
    "把该候选结论放在 answer 的第一句或第一个字段，再简短说明依据和保留意见。"
    "不得用“未能确证/无法确认”开头掩盖已有候选，也不得只输出免责声明。\n"
    "5. 只有在完全没有任何候选，或同口径证据平局时，才 decision=abstain。\n"
    "6. 严格保持用户要求的输出格式，只使用当前对话中已有的证据，不编造链接、数字或引文；"
    "回答中不要提及本段内部审查指令。\n"
    "待审查回答草稿：\n"
)
_REVIEW_OUTPUT_REQUEST = (
    "\n\n请只输出一个 JSON 对象（不要 Markdown 代码块）：\n"
    '{"decision":"commit"或"abstain","answer":"最终答案","reason":"一句话说明"}'
)


def commitment_review_enabled() -> bool:
    raw = os.environ.get("HB_COMMITMENT_REVIEW", "1").strip().lower()
    return raw not in {"0", "false", "no", "off", "disabled"}


def answer_needs_commitment_review(answer: str) -> bool:
    text = (answer or "").strip()
    if not text:
        return False
    head = text[:260].lower()
    return any(marker.lower() in head for marker in _HEDGE_MARKERS)


def _extract_text(content: Any) -> str:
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


def build_review_messages(
    messages: list[dict[str, Any]],
    draft_answer: str,
) -> list[dict[str, Any]]:
    """Reuse the run history and close dangling tool calls before review."""
    answered: set[str] = set()
    for message in messages:
        if message.get("role") == "tool":
            call_id = message.get("tool_call_id")
            if isinstance(call_id, str) and call_id:
                answered.add(call_id)

    review_messages: list[dict[str, Any]] = []
    for message in messages:
        review_messages.append(message)
        if message.get("role") != "assistant":
            continue
        tool_calls = message.get("tool_calls")
        if not isinstance(tool_calls, list):
            continue
        for call in tool_calls:
            if not isinstance(call, dict):
                continue
            call_id = call.get("id")
            if not isinstance(call_id, str) or not call_id or call_id in answered:
                continue
            review_messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call_id,
                    "content": "该工具调用已在收尾阶段记录，未继续执行。",
                }
            )
            answered.add(call_id)
    review_messages.append(
        {
            "role": "user",
            "content": (
                REVIEW_INSTRUCTIONS
                + str(draft_answer or "")
                + _REVIEW_OUTPUT_REQUEST
            ),
        }
    )
    return review_messages


def parse_commitment_review(content: str) -> dict[str, Any] | None:
    text = _extract_text(content).strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        obj = json.loads(text[start : end + 1])
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    decision = str(obj.get("decision", "")).strip().lower()
    if decision not in {"commit", "abstain"}:
        return None
    answer = obj.get("answer", "")
    if not isinstance(answer, str):
        answer = "" if answer is None else str(answer)
    answer = answer.strip()
    if decision == "commit" and not answer:
        return None
    reason = obj.get("reason", "")
    if not isinstance(reason, str):
        reason = "" if reason is None else str(reason)
    return {
        "decision": decision,
        "answer": answer,
        "reason": reason.strip(),
    }


def arbitrate_final_answer(
    llm: Any,
    messages: list[dict[str, Any]],
    draft_answer: str,
    *,
    timeout: float,
    deadline: float,
) -> dict[str, Any]:
    review_messages = build_review_messages(messages, draft_answer)
    try:
        response = llm.chat(
            review_messages,
            [],
            timeout=timeout,
            deadline=deadline,
            max_attempts=1,
        )
    except Exception as exc:  # Keep the draft if the review call itself fails.
        return {
            "decision": "error",
            "answer": "",
            "reason": f"{type(exc).__name__}: {exc}",
        }
    if not isinstance(response, dict):
        return {
            "decision": "error",
            "answer": "",
            "reason": "证据仲裁返回了非对象响应",
        }
    content = _extract_text(response.get("content"))
    parsed = parse_commitment_review(content)
    if parsed is None:
        snippet = " ".join(content.split())[:300]
        return {
            "decision": "error",
            "answer": "",
            "reason": f"证据仲裁返回了无法解析的内容: {snippet}",
        }
    return parsed


__all__ = [
    "REVIEW_MARKER",
    "answer_needs_commitment_review",
    "arbitrate_final_answer",
    "build_review_messages",
    "commitment_review_enabled",
    "parse_commitment_review",
]
