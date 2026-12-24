from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .connectors import ConnectorError, ConnectorRegistry
from .history import HistoryError, HistoryResolver
from .platform_registry import PlatformRegistry
from .research import ResearchEngine
from .skills import SkillError, SkillRegistry
from .tool_registry import build_tool_schemas
from .webtools import WebClient, real_url
from .workspace_guard import WorkspaceGuard
from .time_policy import LOCAL_COMPUTE_DEFAULT_TIMEOUT

MAX_READ_BYTES = 512 * 1024
MAX_WRITE_BYTES = 10 * 1024 * 1024
MAX_TOOL_OUTPUT = 20_000
MAX_PROCESS_OUTPUT = 12_000
MAX_DIR_ENTRIES = 200
MAX_SNAPSHOT_FILES = 20_000
MAX_HISTORY_INPUT = 5 * 1024 * 1024
FETCH_FAILURE_THRESHOLD = 2
FETCH_FAILURE_COOLDOWN_SECONDS = 30.0
JSON_TOOL_NAMES = frozenset(
    {"web_search", "web_fetch", "research", "history", "platform", "load_skill"}
)
JSON_PROTECTED_KEYS = frozenset(
    {
        "status",
        "coverage",
        "conflict",
        "conflicts",
        "url",
        "final_url",
        "source",
        "sources",
        "source_url",
        "error_code",
        "error",
        "provider",
        "as_of",
        "after_cutoff",
        "observed_at",
        "published_at",
        "archive_snapshot",
        "archive_url",
        "id",
        "metric",
        "metric_label",
        "unit",
        "truncated",
    }
)
JSON_TEXT_MARKER = "\n...[内容过长，已截断]...\n"
JSON_METADATA_RESERVE = 128

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    ".mypy_cache",
    ".pytest_cache",
}

DELIVERABLE_SUFFIXES = {
    ".docx",
    ".xlsx",
    ".pptx",
    ".pdf",
    ".csv",
    ".tsv",
    ".txt",
    ".md",
    ".json",
    ".jsonl",
    ".html",
    ".htm",
    ".xml",
    ".yaml",
    ".yml",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".bmp",
    ".webp",
    ".svg",
    ".zip",
    ".py",
    ".js",
    ".ts",
    ".java",
    ".c",
    ".h",
    ".cpp",
    ".hpp",
    ".go",
    ".rs",
    ".sql",
    ".tex",
    ".rtf",
    ".parquet",
}


class ToolError(Exception):
    pass


@dataclass
class _FetchFailure:
    failures: int
    error: str
    last_failed_at: float


def truncate_text(text: str, limit: int = MAX_TOOL_OUTPUT) -> str:
    if len(text) <= limit:
        return text
    marker = f"\n...[已截断 {len(text) - limit} 字符]...\n"
    budget = max(0, limit - len(marker))
    head = budget // 2
    tail = budget - head
    return text[:head] + marker + (text[-tail:] if tail else "")


def _compact_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _json_refs(
    value: Any, *, include_protected: bool
) -> tuple[list[tuple[Any, Any, str]], list[tuple[Any, Any, list[Any]]]]:
    strings: list[tuple[Any, Any, str]] = []
    lists: list[tuple[Any, Any, list[Any]]] = []

    def visit(node: Any) -> None:
        if isinstance(node, dict):
            for key, child in node.items():
                if (
                    not include_protected
                    and str(key) in JSON_PROTECTED_KEYS
                ):
                    continue
                if isinstance(child, str):
                    strings.append((node, key, child))
                elif isinstance(child, list):
                    lists.append((node, key, child))
                visit(child)
        elif isinstance(node, list):
            for index, child in enumerate(node):
                if isinstance(child, str):
                    strings.append((node, index, child))
                elif isinstance(child, list):
                    lists.append((node, index, child))
                visit(child)

    visit(value)
    return strings, lists


def _clip_json_text(value: str) -> str:
    target = max(40, len(value) // 2)
    budget = target - len(JSON_TEXT_MARKER)
    if budget <= 0:
        return value[:target]
    head = max(1, (budget * 2) // 3)
    tail = budget - head
    return (
        value[:head]
        + JSON_TEXT_MARKER
        + (value[-tail:] if tail else "")
    )


def _trim_json_strings(
    value: Any, limit: int, *, include_protected: bool
) -> None:
    while len(_compact_json(value)) > limit:
        strings, _ = _json_refs(
            value, include_protected=include_protected
        )
        if not strings:
            return
        parent, key, current = max(strings, key=lambda ref: len(ref[2]))
        if len(current) <= 80:
            return
        parent[key] = _clip_json_text(current)


def _trim_json_lists(
    value: Any, limit: int, *, include_protected: bool
) -> int:
    omitted = 0
    while len(_compact_json(value)) > limit:
        _, lists = _json_refs(
            value, include_protected=include_protected
        )
        lists = [ref for ref in lists if ref[2]]
        if not lists:
            break
        parent, key, current = max(
            lists, key=lambda ref: len(_compact_json(ref[2]))
        )
        original = list(current)
        low, high = 0, len(original)
        while low < high:
            middle = (low + high + 1) // 2
            current[:] = original[:middle]
            if len(_compact_json(value)) <= limit:
                low = middle
            else:
                high = middle - 1
        current[:] = original[:low]
        dropped = len(original) - low
        if dropped <= 0:
            break
        omitted += dropped
    return omitted


def fit_json_budget(
    payload: str, limit: int = MAX_TOOL_OUTPUT
) -> str:
    """Keep JSON tool output parseable and within ``limit`` characters.

    The original string is returned when it already fits.  Oversized output
    keeps protected metadata, trims long body text from the middle (head and
    tail remain visible), then drops list entries from the tail only as needed.
    The final length is measured *after* JSON serialization, not by estimating
    raw characters.
    """
    if not isinstance(payload, str):
        raise ToolError("JSON 工具输出必须是字符串")
    try:
        data = json.loads(payload)
    except (TypeError, ValueError) as exc:
        raise ToolError("JSON 工具输出无法解析，拒绝返回非法 JSON") from exc
    if len(payload) <= limit:
        return payload

    is_object = isinstance(data, dict)
    reserve = JSON_METADATA_RESERVE if is_object else 0
    trim_limit = max(1, limit - reserve)
    if is_object:
        data["truncated"] = True

    omitted = 0
    if len(_compact_json(data)) > trim_limit:
        _trim_json_strings(
            data, trim_limit, include_protected=False
        )
        omitted += _trim_json_lists(
            data, trim_limit, include_protected=False
        )
    if len(_compact_json(data)) > trim_limit:
        # Metadata itself is unusually large.  Keep its keys and shape, but
        # allow the same bounded trimming as a last resort instead of returning
        # an oversized or syntactically invalid payload.
        _trim_json_strings(data, trim_limit, include_protected=True)
        omitted += _trim_json_lists(
            data, trim_limit, include_protected=True
        )

    if is_object and omitted:
        existing = data.get("omitted_count")
        if isinstance(existing, int) and not isinstance(existing, bool):
            omitted += max(0, existing)
        data["omitted_count"] = omitted

    result = _compact_json(data)
    if len(result) <= limit:
        return result

    # Extremely wide dictionaries of protected/large keys can still exceed the
    # budget after all values were bounded.  Fall back to a valid metadata
    # envelope; do not slice the serialized JSON text.
    fallback: dict[str, Any] = {"truncated": True}
    if omitted:
        fallback["omitted_count"] = omitted
    if is_object:
        for key in (
            "status",
            "conflict",
            "error_code",
            "url",
            "final_url",
            "source",
            "error",
        ):
            if key in data and isinstance(
                data[key], (str, int, float, bool, type(None))
            ):
                fallback[key] = data[key]
    result = _compact_json(fallback)
    if len(result) > limit:
        result = _compact_json({"truncated": True})
    if len(result) > limit:
        result = "{}"
    return result


def decode_bytes(raw: bytes) -> str:
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", errors="replace")
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return raw.decode("gb18030")
        except UnicodeDecodeError:
            return raw.decode("utf-8", errors="replace")


def snapshot_files(
    cwd: Path,
    guard: WorkspaceGuard | None = None,
) -> dict[str, tuple[int, int]]:
    cwd = cwd.resolve()
    guard = guard or WorkspaceGuard(cwd)
    result: dict[str, tuple[int, int]] = {}
    for current, dirs, files in os.walk(cwd):
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in SKIP_DIRS and not guard.is_protected(Path(current) / d)
        )
        base = Path(current)
        for name in files:
            path = base / name
            if guard.is_protected(path):
                continue
            try:
                if not path.is_file():
                    continue
                stat = path.stat()
                rel = path.relative_to(cwd).as_posix()
                result[rel] = (stat.st_size, stat.st_mtime_ns)
            except OSError:
                continue
            if len(result) >= MAX_SNAPSHOT_FILES:
                return result
    return result


def _is_deliverable_name(name: str) -> bool:
    lowered = name.lower()
    if lowered.startswith("~$") or lowered.startswith(".~lock"):
        return False
    if lowered.endswith((".tmp", ".bak", ".swp", ".pyc")):
        return False
    return Path(name).suffix.lower() in DELIVERABLE_SUFFIXES


def auto_output_candidates(
    before: dict[str, tuple[int, int]],
    cwd: Path,
    written: set[Path],
    guard: WorkspaceGuard | None = None,
) -> list[tuple[Path, str]]:
    """Find files created or changed during this run, in a useful order."""
    cwd = cwd.resolve()
    guard = guard or WorkspaceGuard(cwd)
    after = snapshot_files(cwd, guard)
    changed = [
        rel
        for rel, signature in after.items()
        if before.get(rel) != signature
    ]
    changed_set = set(changed)
    for path in sorted(written):
        if guard.is_protected(path):
            continue
        try:
            rel = path.resolve().relative_to(cwd).as_posix()
        except (OSError, ValueError):
            continue
        if rel not in changed_set and (cwd / rel).is_file():
            changed.append(rel)
            changed_set.add(rel)

    deliverables = [rel for rel in changed if _is_deliverable_name(rel)]
    selected = deliverables if deliverables else changed
    selected.sort()
    return [
        (cwd / rel, "本轮生成或修改的文件")
        for rel in selected[:100]
    ]


class Toolbox:
    def __init__(
        self,
        cwd: Path,
        allow_outside: bool = False,
        *,
        web: WebClient | None = None,
        research: ResearchEngine | None = None,
        platform_registry: PlatformRegistry | None = None,
        history: HistoryResolver | None = None,
        skill_registry: SkillRegistry | None = None,
        connector_registry: ConnectorRegistry | None = None,
    ) -> None:
        self.cwd = cwd.resolve()
        self.allow_outside = allow_outside
        self.written: set[Path] = set()
        self.web = web if web is not None else WebClient()
        self.platform_registry = (
            platform_registry
            if platform_registry is not None
            else PlatformRegistry.default(self.web)
        )
        self.research = research if research is not None else ResearchEngine(self.web)
        self.history = (
            history
            if history is not None
            else HistoryResolver(self.web, self.platform_registry)
        )
        self.skill_registry = skill_registry
        self.connector_registry = connector_registry
        self._connector_tool_names = (
            frozenset(connector_registry.tool_names())
            if connector_registry is not None and connector_registry.has_connectors()
            else frozenset()
        )
        self._guard = WorkspaceGuard(self.cwd)
        self._deadline: float | None = None
        self._search_cache: dict[tuple[str, int], str] = {}
        self._fetch_cache: dict[tuple[str, int, str], str] = {}
        self._fetch_failures: dict[tuple[str, int, str], _FetchFailure] = {}
        self._research_cache: dict[str, str] = {}
        self._history_cache: dict[str, str] = {}
        self._platform_cache: dict[str, str] = {}
        # Fail fast when a connector/skill collides with an existing tool name.
        self.tool_schemas()

    def tool_schemas(self) -> list[dict[str, Any]]:
        """Return tool schemas generated from this toolbox's live registries."""
        return build_tool_schemas(
            self.platform_registry,
            skill_registry=self.skill_registry,
            connector_registry=self.connector_registry,
        )

    def set_deadline(self, deadline: float | None) -> None:
        self._deadline = deadline
        for service in (self.web, self.research):
            setter = getattr(service, "set_deadline", None)
            if callable(setter):
                setter(deadline)

    def _ensure_time(self) -> None:
        if self._deadline is not None and self._deadline - time.monotonic() <= 1.0:
            raise ToolError(
                "时间预算不足，已停止联网/长任务；请立即使用已有结果收尾"
            )

    def _bounded_timeout(self, timeout: int) -> int:
        if self._deadline is None:
            return timeout
        remaining = self._deadline - time.monotonic()
        if remaining <= 1.0:
            raise ToolError("时间预算不足，未执行该工具调用")
        return max(1, min(timeout, int(remaining)))

    @staticmethod
    def _repeat_response(payload: str, note: str) -> str:
        try:
            data = json.loads(payload)
        except (TypeError, ValueError):
            return payload
        if not isinstance(data, dict):
            return payload
        data["cached"] = True
        existing = data.get("note")
        data["note"] = (
            f"{existing} {note}"
            if isinstance(existing, str) and existing.strip()
            else note
        )
        return json.dumps(data, ensure_ascii=False)

    def _resolve(self, raw: Any) -> Path:
        if not isinstance(raw, str) or not raw.strip():
            raise ToolError("路径参数不能为空")
        try:
            path = Path(os.path.expanduser(raw.strip()))
            if not path.is_absolute():
                path = self.cwd / path
            path = path.resolve()
        except (OSError, RuntimeError, ValueError) as exc:
            raise ToolError(f"无效路径: {exc}") from exc
        if not self.allow_outside:
            try:
                path.relative_to(self.cwd)
            except ValueError as exc:
                raise ToolError(
                    f"路径必须在任务工作目录 {self.cwd} 内: {raw}"
                ) from exc
        if self._guard.is_protected(path):
            raise ToolError(f"该路径属于受保护的运行轨迹或目录，禁止访问: {raw}")
        return path

    def _load_skill(self, arguments: dict[str, Any]) -> str:
        if self.skill_registry is None or not self.skill_registry.has_skills():
            raise ToolError("当前没有可用的本地技能")
        try:
            payload = self.skill_registry.load(
                arguments.get("name"), arguments.get("resource")
            )
        except SkillError as exc:
            raise ToolError(str(exc)) from exc
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))

    def _call_connector(self, name: str, arguments: dict[str, Any]) -> str:
        if self.connector_registry is None:
            raise ToolError("当前没有可用的 connector")
        try:
            return self.connector_registry.call_tool(name, arguments)
        except ConnectorError as exc:
            raise ToolError(str(exc)) from exc

    def _display(self, path: Path) -> str:
        try:
            return path.relative_to(self.cwd).as_posix()
        except ValueError:
            return str(path)

    def execute(self, name: str, arguments: Any) -> str:
        if not isinstance(arguments, dict):
            raise ToolError("工具参数需要是 JSON 对象")
        handlers = {
            "list_dir": self._list_dir,
            "read_file": self._read_file,
            "write_file": self._write_file,
            "run_python": self._run_python,
            "run_shell": self._run_shell,
            "web_search": self._web_search,
            "web_fetch": self._web_fetch,
            "research": self._research,
            "history": self._history,
            "platform": self._platform,
        }
        if self.skill_registry is not None and self.skill_registry.has_skills():
            handlers["load_skill"] = self._load_skill
        for tool_name in self._connector_tool_names:
            handlers[tool_name] = (
                lambda arguments, _name=tool_name: self._call_connector(
                    _name, arguments
                )
            )
        handler = handlers.get(name)
        if handler is None:
            raise ToolError(f"未知工具: {name}")
        try:
            result = handler(arguments)
            if name in JSON_TOOL_NAMES:
                return fit_json_budget(result)
            return truncate_text(result)
        except ToolError:
            raise
        except Exception as exc:  # Keep tool failures in the model loop.
            raise ToolError(f"{type(exc).__name__}: {exc}") from exc

    def _list_dir(self, arguments: dict[str, Any]) -> str:
        directory = self._resolve(arguments.get("path", "."))
        if not directory.is_dir():
            raise ToolError(f"不是目录: {arguments.get('path', '.')}")
        try:
            entries = list(directory.iterdir())
        except OSError as exc:
            raise ToolError(f"无法读取目录: {exc}") from exc
        entries.sort(key=lambda item: (not item.is_dir(), item.name.lower()))
        entries = [
            item
            for item in entries
            if not (item.is_dir() and item.name in SKIP_DIRS)
            and not self._guard.is_protected(item)
        ]
        lines: list[str] = []
        shown = 0
        for entry in entries:
            if shown >= MAX_DIR_ENTRIES:
                break
            rel = self._display(entry)
            if entry.is_dir():
                lines.append(f"[DIR]  {rel}")
            else:
                try:
                    size = entry.stat().st_size
                except OSError:
                    size = -1
                lines.append(f"[FILE] {rel} ({size} bytes)")
            shown += 1
        total = len(entries)
        if total > shown:
            lines.append(f"... 仅显示前 {shown} 项，共 {total} 项")
        return "\n".join(lines) if lines else "(空目录)"

    def _read_file(self, arguments: dict[str, Any]) -> str:
        path = self._resolve(arguments.get("path"))
        if not path.is_file():
            raise ToolError(f"文件不存在或不是普通文件: {arguments.get('path')}")
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise ToolError(f"读取文件失败: {exc}") from exc
        if b"\x00" in raw[:4096]:
            raise ToolError(
                f"这是二进制文件（{len(raw)} 字节），请用 run_python 解析后输出文本"
            )
        truncated = len(raw) > MAX_READ_BYTES
        if truncated:
            raw = raw[:MAX_READ_BYTES]
        text = decode_bytes(raw)
        header = f"文件: {self._display(path)} ({len(text)} 字符"
        header += "，已截断)" if truncated else ")"
        return f"{header}\n{text}"

    def _write_file(self, arguments: dict[str, Any]) -> str:
        path = self._resolve(arguments.get("path"))
        content = arguments.get("content")
        if not isinstance(content, str):
            raise ToolError("content 必须是字符串")
        encoded = content.encode("utf-8")
        if len(encoded) > MAX_WRITE_BYTES:
            raise ToolError(
                f"文件内容过大（{len(encoded)} 字节，上限 {MAX_WRITE_BYTES}）"
            )
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(encoded)
        except OSError as exc:
            raise ToolError(f"写入文件失败: {exc}") from exc
        self.written.add(path)
        return f"已写入 {self._display(path)} ({len(encoded)} 字节)"

    def _run_process(
        self,
        args: list[str],
        *,
        input_bytes: bytes | None,
        timeout: int,
    ) -> str:
        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        try:
            completed = subprocess.run(
                args,
                cwd=str(self.cwd),
                input=input_bytes,
                stdin=None if input_bytes is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                env=env,
            )
        except subprocess.TimeoutExpired:
            return f"命令超时（{timeout} 秒）"
        except OSError as exc:
            return f"无法启动命令: {exc}"
        stdout = decode_bytes(completed.stdout)
        stderr = decode_bytes(completed.stderr)
        combined = f"exit_code={completed.returncode}\n"
        if stdout:
            combined += f"[stdout]\n{stdout}"
        if stderr:
            combined += f"\n[stderr]\n{stderr}"
        return truncate_text(combined, MAX_PROCESS_OUTPUT)

    def _run_python(self, arguments: dict[str, Any]) -> str:
        code = arguments.get("code")
        if not isinstance(code, str) or not code.strip():
            raise ToolError("code 必须是非空字符串")
        timeout = _clamp_timeout(
            arguments.get("timeout"),
            default=LOCAL_COMPUTE_DEFAULT_TIMEOUT,
        )
        timeout = self._bounded_timeout(timeout)
        return self._run_process(
            [sys.executable, "-"],
            input_bytes=code.encode("utf-8"),
            timeout=timeout,
        )

    def _run_shell(self, arguments: dict[str, Any]) -> str:
        command = arguments.get("command")
        if not isinstance(command, str) or not command.strip():
            raise ToolError("command 必须是非空字符串")
        timeout = _clamp_timeout(
            arguments.get("timeout"),
            default=LOCAL_COMPUTE_DEFAULT_TIMEOUT,
        )
        timeout = self._bounded_timeout(timeout)
        if os.name == "nt":
            args = [
                "powershell.exe",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                command,
            ]
        else:
            args = [os.environ.get("SHELL", "/bin/sh"), "-c", command]
        return self._run_process(args, input_bytes=None, timeout=timeout)

    def _web_search(self, arguments: dict[str, Any]) -> str:
        query = arguments.get("query")
        if not isinstance(query, str) or not query.strip():
            raise ToolError("query 必须是非空字符串")
        query = query.strip()
        max_results = _clamp_int(
            arguments.get("max_results"),
            default=6,
            low=1,
            high=10,
            label="max_results",
        )
        cache_key = (query, max_results)
        if cache_key in self._search_cache:
            return self._repeat_response(
                self._search_cache[cache_key],
                "本次运行中相同搜索已执行过，未重复联网；请更换关键词或利用已有结果。",
            )
        self._ensure_time()
        result = self.web.search(query, max_results)
        self._search_cache[cache_key] = result
        return result

    def _web_fetch(self, arguments: dict[str, Any]) -> str:
        url = arguments.get("url")
        if not isinstance(url, str) or not url.strip():
            raise ToolError("url 必须是非空字符串")
        max_chars = _clamp_int(
            arguments.get("max_chars"),
            default=12_000,
            low=1_000,
            high=MAX_TOOL_OUTPUT,
            label="max_chars",
        )
        as_of = arguments.get("as_of")
        if as_of is not None and not isinstance(as_of, str):
            raise ToolError("as_of 必须是 YYYY-MM-DD 字符串")
        as_of_text = as_of.strip() if as_of and as_of.strip() else ""
        normalized = real_url(url) or url
        cache_key = (normalized, max_chars, as_of_text)
        failure = self._fetch_failures.get(cache_key)
        if failure is not None and failure.failures >= FETCH_FAILURE_THRESHOLD:
            remaining = (
                failure.last_failed_at
                + FETCH_FAILURE_COOLDOWN_SECONDS
                - time.monotonic()
            )
            if remaining > 0:
                wait = max(1, math.ceil(remaining))
                raise ToolError(
                    "该 URL 在本轮相同参数下已连续抓取失败 "
                    f"{failure.failures} 次，约 {wait} 秒后才允许再次重试；"
                    "请先换来源、换参数或改用其他线索: "
                    f"{failure.error}"
                )
        if cache_key in self._fetch_cache:
            return self._repeat_response(
                self._fetch_cache[cache_key],
                "本次运行中同一 URL 已抓取成功，未重复联网；请直接使用已有内容或换来源。",
            )
        self._ensure_time()
        try:
            if as_of_text:
                result = self.web.fetch(normalized, max_chars, as_of_text)
            else:
                result = self.web.fetch(normalized, max_chars)
        except Exception as exc:
            self._fetch_failures[cache_key] = _FetchFailure(
                failures=(failure.failures + 1 if failure is not None else 1),
                error=str(exc)[:300],
                last_failed_at=time.monotonic(),
            )
            raise
        self._fetch_failures.pop(cache_key, None)
        self._fetch_cache[cache_key] = result
        return result

    def _research(self, arguments: dict[str, Any]) -> str:
        query = arguments.get("query")
        if not isinstance(query, str) or not query.strip():
            raise ToolError("query 必须是非空字符串")
        queries = arguments.get("queries")
        if queries is not None:
            if not isinstance(queries, list) or not all(
                isinstance(item, str) and item.strip() for item in queries
            ):
                raise ToolError("queries 必须是非空字符串数组")
            if len(queries) > 8:
                raise ToolError("queries 最多 8 条")
        platforms = arguments.get("platforms")
        if platforms is not None:
            if not isinstance(platforms, list) or not all(
                isinstance(item, str) and item.strip() for item in platforms
            ):
                raise ToolError("platforms 必须是字符串数组")
            if len(platforms) > 8:
                raise ToolError("platforms 最多 8 个")
        as_of = arguments.get("as_of")
        if as_of is not None and not isinstance(as_of, str):
            raise ToolError("as_of 必须是 YYYY-MM-DD 字符串")
        max_results = _clamp_int(
            arguments.get("max_results"),
            default=6,
            low=1,
            high=12,
            label="max_results",
        )
        open_pages = _clamp_int(
            arguments.get("open_pages"),
            default=2,
            low=0,
            high=5,
            label="open_pages",
        )
        research_args = {
            "query": query.strip(),
            "queries": queries,
            "platforms": platforms,
            "as_of": as_of.strip()
            if isinstance(as_of, str) and as_of.strip()
            else None,
            "max_results": max_results,
            "open_pages": open_pages,
        }
        # Keep the cache key deterministic without depending on dict ordering.
        cache_key = json.dumps(
            research_args,
            ensure_ascii=False,
            sort_keys=True,
        )
        if cache_key in self._research_cache:
            return self._repeat_response(
                self._research_cache[cache_key],
                "本次运行中相同参数的 research 已执行过，请直接使用已有证据，"
                "不要原样重复调用。",
            )
        self._ensure_time()
        result = self.research.run(
            query.strip(),
            queries=queries,
            platforms=platforms,
            as_of=research_args["as_of"],
            max_results=max_results,
            open_pages=open_pages,
        )
        self._research_cache[cache_key] = result
        return result

    def _history(self, arguments: dict[str, Any]) -> str:
        payload = dict(arguments)
        input_file = payload.pop("input_file", None)
        has_input_file = input_file is not None
        if has_input_file:
            path = self._resolve(input_file)
            if not path.is_file():
                raise ToolError(f"历史统计输入文件不存在: {input_file}")
            try:
                if path.stat().st_size > MAX_HISTORY_INPUT:
                    raise ToolError("历史统计输入文件超过 5 MiB 上限")
                data = json.loads(decode_bytes(path.read_bytes()))
            except ToolError:
                raise
            except (OSError, ValueError) as exc:
                raise ToolError(f"无法解析历史统计输入文件: {exc}") from exc
            if not isinstance(data, dict):
                raise ToolError("历史统计输入文件必须包含 JSON 对象")
            merged = dict(data)
            for key, value in payload.items():
                if value is not None:
                    merged[key] = value
            payload = merged
        cache_key = json.dumps(
            payload, ensure_ascii=False, sort_keys=True, default=str
        )
        if not has_input_file and cache_key in self._history_cache:
            return self._repeat_response(
                self._history_cache[cache_key],
                "本次运行中相同参数的历史统计已计算过，未重复计算；请直接使用已有结果。",
            )
        self._ensure_time()
        try:
            result = self.history.resolve(payload)
        except HistoryError as exc:
            raise ToolError(str(exc)) from exc
        if not has_input_file:
            self._history_cache[cache_key] = result
        return result

    def _platform(self, arguments: dict[str, Any]) -> str:
        action = str(arguments.get("action") or "").strip().lower()
        supported = self.platform_registry.implemented_actions()
        if action not in supported:
            raise ToolError(
                f"platform.action 未实现: {action or '(empty)'}；"
                f"当前注册表支持: {', '.join(supported)}"
            )
        payload = {
            key: arguments[key]
            for key in ("action", "platform", "query", "target", "metrics", "limit")
            if key in arguments and arguments[key] is not None
        }
        cache_key = json.dumps(
            payload, ensure_ascii=False, sort_keys=True, default=str
        )
        cacheable = action != "capabilities"
        if cacheable and cache_key in self._platform_cache:
            return self._repeat_response(
                self._platform_cache[cache_key],
                "本次运行中相同参数的 platform 调用已执行过，未重复访问平台；"
                "请按已有 status/fallback 处理，不要原样重试。",
            )
        if cacheable:
            self._ensure_time()
        try:
            if action == "capabilities":
                result = self.platform_registry.capabilities(
                    arguments.get("platform")
                )
            elif action == "find":
                result = self.platform_registry.find(
                    arguments.get("platform"),
                    arguments.get("query"),
                    arguments.get("limit", 5),
                )
            else:
                result = self.platform_registry.observe(
                    arguments.get("target"),
                    platform=arguments.get("platform"),
                    metrics=arguments.get("metrics"),
                )
        except (TypeError, ValueError) as exc:
            raise ToolError(str(exc)) from exc
        text = json.dumps(result, ensure_ascii=False)
        if cacheable:
            self._platform_cache[cache_key] = text
        return text


def _clamp_timeout(value: Any, default: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool):
        raise ToolError("timeout 必须是数字")
    try:
        timeout = int(value)
    except (TypeError, ValueError) as exc:
        raise ToolError("timeout 必须是数字") from exc
    # The actual upper bound comes from the Toolbox deadline (the remaining
    # time before the final-staging reserve), not from a fixed per-tool cap.
    return max(1, timeout)


def _clamp_int(
    value: Any,
    *,
    default: int,
    low: int,
    high: int,
    label: str,
) -> int:
    if value is None:
        return default
    if isinstance(value, bool):
        raise ToolError(f"{label} 必须是整数")
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ToolError(f"{label} 必须是整数") from exc
    return max(low, min(number, high))
