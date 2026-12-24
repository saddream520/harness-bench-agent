from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass
from typing import Any


DEFAULT_CONTEXT_TOKEN_LIMIT = 64_000
MIN_CONTEXT_TOKEN_LIMIT = 4_000
MAX_CONTEXT_TOKEN_LIMIT = 1_000_000
DEFAULT_MAX_TOOL_CALLS_PER_STEP = 8
MAX_TOOL_CALLS_PER_STEP = 32
DEFAULT_COMPACT_RATIO = 0.65
DEFAULT_KEEP_RECENT_TOOL_MESSAGES = 6
MIN_COMPACT_TARGET = 1_000
IMAGE_TOKEN_ESTIMATE = 1_000
_MESSAGE_OVERHEAD = 8
_TOOL_CALL_OVERHEAD = 6


def _env_int(name: str, default: int, low: int, high: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return max(low, min(value, high))


@dataclass
class ContextPolicy:
    """Bounds for the model-visible conversation history."""

    token_limit: int = DEFAULT_CONTEXT_TOKEN_LIMIT
    compact_ratio: float = DEFAULT_COMPACT_RATIO
    max_tool_calls_per_step: int = DEFAULT_MAX_TOOL_CALLS_PER_STEP
    keep_recent_tool_messages: int = DEFAULT_KEEP_RECENT_TOOL_MESSAGES

    def __post_init__(self) -> None:
        self.token_limit = max(
            MIN_CONTEXT_TOKEN_LIMIT,
            min(int(self.token_limit), MAX_CONTEXT_TOKEN_LIMIT),
        )
        self.compact_ratio = max(0.25, min(float(self.compact_ratio), 0.9))
        self.max_tool_calls_per_step = max(
            1,
            min(int(self.max_tool_calls_per_step), MAX_TOOL_CALLS_PER_STEP),
        )
        self.keep_recent_tool_messages = max(
            0,
            min(int(self.keep_recent_tool_messages), 32),
        )

    @property
    def target_tokens(self) -> int:
        return max(1, int(self.token_limit * self.compact_ratio))

    def overflow_target(self, current_tokens: int) -> int:
        """Choose a smaller target after the provider rejects the request."""

        reduced = int(max(1, current_tokens) * 0.45)
        return max(MIN_COMPACT_TARGET, min(reduced, self.target_tokens))

    @classmethod
    def from_env(cls) -> "ContextPolicy":
        return cls(
            token_limit=_env_int(
                "HB_CONTEXT_TOKENS",
                DEFAULT_CONTEXT_TOKEN_LIMIT,
                MIN_CONTEXT_TOKEN_LIMIT,
                MAX_CONTEXT_TOKEN_LIMIT,
            ),
            max_tool_calls_per_step=_env_int(
                "HB_MAX_TOOL_CALLS_PER_STEP",
                DEFAULT_MAX_TOOL_CALLS_PER_STEP,
                1,
                MAX_TOOL_CALLS_PER_STEP,
            ),
        )


def estimate_text_tokens(text: str) -> int:
    """Conservatively estimate tokens without depending on a tokenizer."""

    if not text:
        return 0
    ascii_chars = sum(1 for char in text if char.isascii())
    other_chars = len(text) - ascii_chars
    # English and JSON are usually around 3 chars/token; CJK is near 1 char/token.
    estimate = ascii_chars / 3.0 + other_chars * 1.2
    return max(1, math.ceil(estimate))


def estimate_content_tokens(content: Any) -> int:
    if content is None:
        return 0
    if isinstance(content, str):
        return estimate_text_tokens(content)
    if isinstance(content, list):
        total = 0
        for part in content:
            if isinstance(part, str):
                total += estimate_text_tokens(part)
            elif isinstance(part, dict):
                if part.get("type") == "image_url":
                    # Do not count the base64 payload as text tokens.
                    total += IMAGE_TOKEN_ESTIMATE
                elif part.get("type") == "text" and isinstance(part.get("text"), str):
                    total += estimate_text_tokens(part["text"])
                else:
                    total += estimate_text_tokens(
                        json.dumps(part, ensure_ascii=False)
                    )
            else:
                total += estimate_text_tokens(str(part))
        return total
    return estimate_text_tokens(str(content))


def estimate_message_tokens(message: dict[str, Any]) -> int:
    if not isinstance(message, dict):
        return estimate_text_tokens(str(message))
    total = _MESSAGE_OVERHEAD + estimate_content_tokens(message.get("content"))
    name = message.get("name")
    if isinstance(name, str):
        total += estimate_text_tokens(name)
    tool_calls = message.get("tool_calls")
    if isinstance(tool_calls, list):
        for call in tool_calls:
            total += _TOOL_CALL_OVERHEAD
            if not isinstance(call, dict):
                total += estimate_text_tokens(str(call))
                continue
            function = call.get("function")
            if not isinstance(function, dict):
                total += estimate_text_tokens(json.dumps(call, ensure_ascii=False))
                continue
            total += estimate_text_tokens(str(function.get("name", "")))
            arguments = function.get("arguments")
            if isinstance(arguments, str):
                total += estimate_text_tokens(arguments)
            elif arguments is not None:
                total += estimate_text_tokens(
                    json.dumps(arguments, ensure_ascii=False)
                )
    return total


def estimate_messages_tokens(messages: list[dict[str, Any]]) -> int:
    return sum(estimate_message_tokens(message) for message in messages)


def _shrink_text(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    marker = f"\n...[上下文压缩：原 {len(text)} 字符，已省略中间内容]...\n"
    if limit <= len(marker):
        return text[: max(0, limit)]
    budget = max(0, limit - len(marker))
    head_budget = budget * 3 // 5
    tail_budget = budget - head_budget
    head = text[:head_budget]
    tail = text[-tail_budget:] if tail_budget else ""
    return head + marker + tail


def _compact_tool_message(message: dict[str, Any], limit: int) -> bool:
    if message.get("role") != "tool":
        return False
    content = message.get("content")
    if not isinstance(content, str):
        return False
    compacted = _shrink_text(content, limit)
    if compacted == content:
        return False
    message["content"] = compacted
    return True


def _compact_tool_arguments(
    message: dict[str, Any],
    min_chars: int,
) -> bool:
    tool_calls = message.get("tool_calls")
    if not isinstance(tool_calls, list):
        return False
    placeholder = json.dumps({"_context_compacted": True}, ensure_ascii=False)
    changed = False
    for call in tool_calls:
        if not isinstance(call, dict):
            continue
        function = call.get("function")
        if not isinstance(function, dict):
            continue
        arguments = function.get("arguments")
        if (
            isinstance(arguments, str)
            and len(arguments) > min_chars
            and arguments != placeholder
        ):
            function["arguments"] = placeholder
            changed = True
    return changed


def _compact_assistant_content(message: dict[str, Any], limit: int) -> bool:
    if message.get("role") != "assistant":
        return False
    content = message.get("content")
    if not isinstance(content, str) or not content:
        return False
    compacted = _shrink_text(content, limit)
    if compacted == content:
        return False
    message["content"] = compacted
    return True


def compact_messages(
    messages: list[dict[str, Any]],
    target_tokens: int,
    *,
    keep_recent: int = DEFAULT_KEEP_RECENT_TOOL_MESSAGES,
) -> tuple[int, int]:
    """Compact old tool output while preserving the message protocol.

    Messages are never removed: every assistant tool call keeps its matching
    tool result id. The return value is (changed message count, final estimate).
    """

    target = max(1, int(target_tokens))
    total = estimate_messages_tokens(messages)
    if total <= target:
        return 0, total

    changed: set[int] = set()
    tool_indices = [
        index for index, message in enumerate(messages) if message.get("role") == "tool"
    ]
    call_indices = [
        index
        for index, message in enumerate(messages)
        if isinstance(message.get("tool_calls"), list)
        and message.get("tool_calls")
    ]
    keep_recent = max(0, int(keep_recent))
    if keep_recent > 0:
        old_tool_indices = (
            tool_indices[:-keep_recent]
            if len(tool_indices) > keep_recent
            else []
        )
    else:
        old_tool_indices = list(tool_indices)
    old_call_indices = call_indices[:-2] if len(call_indices) > 2 else []
    assistant_indices = [
        index
        for index, message in enumerate(messages)
        if message.get("role") == "assistant"
        and isinstance(message.get("content"), str)
        and message.get("content")
    ]
    old_assistant_indices = (
        assistant_indices[:-2] if len(assistant_indices) > 2 else []
    )

    def shrink_tools(indices: list[int], limit: int) -> None:
        nonlocal total
        for index in indices:
            if total <= target:
                return
            before = estimate_message_tokens(messages[index])
            if not _compact_tool_message(messages[index], limit):
                continue
            after = estimate_message_tokens(messages[index])
            total += after - before
            changed.add(index)

    def shrink_arguments(indices: list[int], min_chars: int) -> None:
        nonlocal total
        for index in indices:
            if total <= target:
                return
            before = estimate_message_tokens(messages[index])
            if not _compact_tool_arguments(messages[index], min_chars):
                continue
            after = estimate_message_tokens(messages[index])
            total += after - before
            changed.add(index)

    def shrink_assistant_content(indices: list[int], limit: int) -> None:
        nonlocal total
        for index in indices:
            if total <= target:
                return
            before = estimate_message_tokens(messages[index])
            if not _compact_assistant_content(messages[index], limit):
                continue
            after = estimate_message_tokens(messages[index])
            total += after - before
            changed.add(index)

    if total > target:
        shrink_tools(old_tool_indices, 4000)
    if total > target:
        shrink_tools(old_tool_indices, 1500)
    if total > target:
        shrink_tools(old_tool_indices, 500)
    if total > target:
        shrink_tools(tool_indices, 4000)
    if total > target:
        shrink_tools(tool_indices, 1500)
    if total > target:
        shrink_arguments(old_call_indices, 1000)
    if total > target:
        shrink_tools(tool_indices, 500)
    if total > target:
        shrink_arguments(call_indices, 0)
    if total > target:
        shrink_assistant_content(old_assistant_indices, 2000)
    if total > target:
        shrink_tools(tool_indices, 200)
    if total > target:
        shrink_assistant_content(assistant_indices, 500)

    return len(changed), estimate_messages_tokens(messages)
