from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path
from typing import Any

from .redact import Redactor


# These characters are legal in JSON strings but are treated as line breaks by
# Python's str.splitlines() and some other line-oriented readers.  Escaping them
# keeps each record physically on one JSONL line for every reader.
_LINE_SEPARATOR_ESCAPES = str.maketrans(
    {
        "\u0085": "\\u0085",
        "\u2028": "\\u2028",
        "\u2029": "\\u2029",
    }
)


class TraceWriter:
    """Write one UTF-8 JSON object per line, with a strictly sequential seq."""

    def __init__(self, directory: Path, redactor: Redactor) -> None:
        directory = directory.resolve()
        directory.mkdir(parents=True, exist_ok=True)
        name = f"hb_trace_{int(time.time() * 1000)}_{uuid.uuid4().hex[:10]}.jsonl"
        self.path = (directory / name).resolve()
        self._fh = self.path.open("w", encoding="utf-8", newline="\n")
        self._seq = 0
        self._turn = 1
        self._redactor = redactor

    @property
    def redactor(self) -> Redactor:
        return self._redactor

    def _write(self, role: str, **fields: Any) -> None:
        if self._fh is None:
            raise RuntimeError("trace 已关闭")
        record: dict[str, Any] = {
            "seq": self._seq,
            "turn": self._turn,
            "time": int(time.time() * 1000),
            "role": role,
        }
        record.update(fields)
        safe = self._redactor.obj(record)
        line = json.dumps(
            safe,
            ensure_ascii=False,
            separators=(",", ":"),
            default=str,
        ).translate(_LINE_SEPARATOR_ESCAPES)
        self._fh.write(line + "\n")
        self._fh.flush()
        self._seq += 1

    def user(self, content: str) -> None:
        self._write("user", content=str(content))

    def assistant(self, content: str) -> None:
        self._write("assistant", content=str(content or ""))

    def tool(self, name: str, arguments: Any, result: Any) -> None:
        args_obj = arguments if isinstance(arguments, dict) else {"value": arguments}
        self._write(
            "tool",
            name=str(name or "unknown"),
            arguments=args_obj,
            result=str(result),
        )

    def close(self) -> None:
        if self._fh is None:
            return
        self._fh.flush()
        try:
            os.fsync(self._fh.fileno())
        except OSError:
            pass
        self._fh.close()
        self._fh = None


def validate_trace_file(path: Path) -> None:
    """Fail fast if our own trace could be rejected by the Runner."""
    if not path.is_absolute():
        raise ValueError("trace 路径必须是绝对路径")
    if path.suffix.lower() != ".jsonl":
        raise ValueError("trace 文件扩展名必须是 .jsonl")
    # JSONL records are separated by LF only.  str.splitlines() also splits
    # on characters such as U+0085, which may legitimately occur inside a JSON
    # string (for example, in raw output from run_python).
    raw = path.read_bytes().decode("utf-8")
    lines = raw.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines:
        raise ValueError("trace 至少需要一条记录")
    expected_seq = 0
    valid_roles = {"user", "assistant", "tool", "system"}
    for line_no, line in enumerate(lines, start=1):
        if not line.strip():
            raise ValueError(f"trace 第 {line_no} 行是空行")
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"trace 第 {line_no} 行不是合法 JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"trace 第 {line_no} 行需要 JSON 对象")
        seq = obj.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool):
            raise ValueError(f"trace 第 {line_no} 行 seq 类型错误")
        if seq != expected_seq:
            raise ValueError(f"trace 第 {line_no} 行 seq 应为 {expected_seq}")
        role = obj.get("role")
        if not isinstance(role, str) or role not in valid_roles:
            raise ValueError(f"trace 第 {line_no} 行 role 缺失或无效")
        turn = obj.get("turn")
        if not isinstance(turn, int) or isinstance(turn, bool) or turn < 1:
            raise ValueError(f"trace 第 {line_no} 行 turn 类型错误")
        timestamp = obj.get("time")
        if not isinstance(timestamp, (int, float)) or isinstance(timestamp, bool):
            raise ValueError(f"trace 第 {line_no} 行 time 类型错误")
        if role == "tool":
            if not isinstance(obj.get("name"), str) or not obj["name"]:
                raise ValueError(f"trace 第 {line_no} 行缺少 name")
            if not isinstance(obj.get("arguments"), dict):
                raise ValueError(f"trace 第 {line_no} 行 arguments 类型错误")
            if "result" not in obj or not isinstance(obj.get("result"), str):
                raise ValueError(f"trace 第 {line_no} 行缺少 result")
        else:
            if "content" in obj and not isinstance(obj.get("content"), str):
                raise ValueError(f"trace 第 {line_no} 行 content 类型错误")
        expected_seq += 1
