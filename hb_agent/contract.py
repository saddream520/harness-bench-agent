from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Iterable

from .redact import Redactor
from .workspace_guard import WorkspaceGuard

MAX_ANSWER_BYTES = 1024 * 1024
MAX_OUTPUTS = 100
MAX_OUTPUT_BYTES_TOTAL = 12 * 1024 * 1024
MAX_DESCRIPTION_CHARS = 4000


def clamp_utf8(text: str, limit: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= limit:
        return text
    return encoded[:limit].decode("utf-8", errors="ignore")


def sanitize_markers(text: str) -> str:
    text = re.sub(
        r"<\s*hb_result\s*>",
        "&lt;hb_result&gt;",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r"<\s*/\s*hb_result\s*>",
        "&lt;/hb_result&gt;",
        text,
        flags=re.IGNORECASE,
    )
    return text


def parse_structured_final(content: str) -> dict[str, Any] | None:
    """Accept a final message that embeds the answer/outputs JSON contract."""
    text = (content or "").strip()
    candidates: list[str] = [text]
    candidates.extend(
        match.strip()
        for match in re.findall(
            r"```(?:json)?\s*(.*?)```",
            text,
            flags=re.DOTALL | re.IGNORECASE,
        )
    )
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        candidates.append(text[start : end + 1])

    seen: set[str] = set()
    for candidate in candidates:
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        try:
            obj = json.loads(candidate)
        except (json.JSONDecodeError, TypeError):
            continue
        if not isinstance(obj, dict) or "answer" not in obj:
            continue
        answer = obj.get("answer")
        if isinstance(answer, (str, int, float)) and not isinstance(answer, bool):
            outputs = obj.get("outputs")
            parsed: dict[str, Any] = {
                "answer": str(answer),
                "outputs": outputs if isinstance(outputs, list) else [],
            }
            if "status" in obj:
                parsed["status"] = obj.get("status")
            return parsed
    return None


def _readable_regular_file_size(path: Path) -> int | None:
    try:
        if not path.is_file():
            return None
        with path.open("rb") as handle:
            handle.read(1)
        return path.stat().st_size
    except OSError:
        return None


def _normalize_output_path(raw: Any, cwd: Path) -> tuple[Path, str] | None:
    if not isinstance(raw, str):
        return None
    raw = raw.strip()
    if not raw:
        return None
    try:
        candidate = Path(os.path.expanduser(raw))
        if not candidate.is_absolute():
            candidate = (cwd / candidate).resolve()
        else:
            candidate = candidate.resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    try:
        display = candidate.relative_to(cwd).as_posix()
    except ValueError:
        display = str(candidate)
    return candidate, display


def _submission_key(display: str, absolute: Path) -> str:
    # The Runner uses the basename for absolute paths and the path with
    # directory structure for relative paths.
    if Path(display).is_absolute():
        return absolute.name.lower()
    return display.replace("\\", "/").lower()


def _clean_description(value: Any, redactor: Redactor, fallback: str) -> str:
    text = value if isinstance(value, str) else ""
    text = sanitize_markers(redactor.text(text)).strip()
    if not text:
        text = fallback
    return clamp_utf8(text, MAX_DESCRIPTION_CHARS)


def build_result(
    *,
    answer: Any,
    outputs: Any,
    cwd: Path,
    trace_path: Path,
    redactor: Redactor,
    auto_candidates: Iterable[Path | tuple[Path, str]] = (),
) -> dict[str, Any]:
    """Produce the exact object that will live inside <hb_result>."""
    cwd = cwd.resolve()
    trace_path = trace_path.resolve()
    guard = WorkspaceGuard(cwd, extra_paths=(trace_path,))
    if isinstance(answer, str):
        answer_text = answer
    elif answer is None:
        answer_text = ""
    else:
        answer_text = str(answer)
    answer_text = sanitize_markers(redactor.text(answer_text))
    if not answer_text.strip():
        answer_text = "任务已完成。"
    answer_text = clamp_utf8(answer_text, MAX_ANSWER_BYTES)

    raw_items = outputs if isinstance(outputs, list) else []
    normalized: list[dict[str, str]] = []
    seen_keys: set[str] = set()
    total_size = 0

    def add_output(item: Any, *, fallback_description: str, auto: bool) -> bool:
        nonlocal total_size
        if len(normalized) >= MAX_OUTPUTS:
            return False
        if auto:
            path_value = str(item[0]) if isinstance(item, tuple) else str(item)
            description_value: Any = item[1] if isinstance(item, tuple) else ""
        else:
            if not isinstance(item, dict):
                return False
            path_value = item.get("path")
            description_value = item.get("content")
        normalized_path = _normalize_output_path(path_value, cwd)
        if normalized_path is None:
            return False
        absolute, display = normalized_path
        if guard.is_protected(absolute):
            return False
        key = _submission_key(display, absolute)
        if key in seen_keys:
            return False
        size = _readable_regular_file_size(absolute)
        if size is None:
            return False
        if total_size + size > MAX_OUTPUT_BYTES_TOTAL:
            return False
        content = _clean_description(description_value, redactor, fallback_description)
        normalized.append({"path": display, "content": content})
        seen_keys.add(key)
        total_size += size
        return True

    for item in raw_items[:MAX_OUTPUTS]:
        if len(normalized) >= MAX_OUTPUTS:
            break
        add_output(
            item,
            fallback_description="由 Agent 生成的文件",
            auto=False,
        )

    # If the model did not supply usable output metadata, recover any files
    # that appeared or changed in the task working directory.
    if not normalized and auto_candidates:
        for candidate in auto_candidates:
            if len(normalized) >= MAX_OUTPUTS:
                break
            if isinstance(candidate, tuple):
                path_part, description_part = candidate
                fallback = str(description_part) or "由 Agent 生成的文件"
                add_output(
                    (path_part, fallback),
                    fallback_description=fallback,
                    auto=True,
                )
            else:
                fallback = "由 Agent 生成的文件"
                add_output(
                    (candidate, fallback),
                    fallback_description=fallback,
                    auto=True,
                )

    return {
        "answer": answer_text,
        "outputs": normalized,
        "trace": str(trace_path),
    }
