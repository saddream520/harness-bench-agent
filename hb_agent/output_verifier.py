"""Verify that finish outputs are real, safe, and satisfy task file requests."""
from __future__ import annotations

import os
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from .contract import MAX_OUTPUT_BYTES_TOTAL, MAX_OUTPUTS
from .verification import VerificationContext, VerifierResult
from .workspace_guard import WorkspaceGuard

_FILE_EXTENSIONS = (
    "txt|md|markdown|json|jsonl|csv|tsv|xlsx?|docx?|pptx?|pdf|png|jpe?g|"
    "gif|bmp|webp|svg|zip|tar|gz|7z|py|js|ts|ipynb|html?|xml|ya?ml|toml|"
    "ini|cfg|log|sql|parquet|bin|out|dat|asc|tex|rtf|geojson|pkl|npy|pt|"
    "onnx|pbf|h5"
)
_EXT = rf"(?:{_FILE_EXTENSIONS})"
_PATH_SEGMENT = r"[A-Za-z0-9_.-]+"
_FILE_RE = re.compile(
    rf"""
    (?P<bracket_open>[（(\[【「『《])
    (?P<bracketed>[^()\[\]【】「」『』《》\r\n]{{1,200}}\.{_EXT})
    (?P<bracket_close>[）)\]】」』》])
    |
    (?P<quote>[`'"“”‘’])(?P<quoted>[^`'"“”‘’\r\n]{{1,200}}\.{_EXT})(?P=quote)
    |
    (?<![A-Za-z0-9_./\\-])
    (?P<bare>(?:[A-Za-z]:[\\/])?
        (?:{_PATH_SEGMENT}[\\/])*
        {_PATH_SEGMENT}\.{_EXT})
    (?![\w])
    """,
    re.IGNORECASE | re.VERBOSE,
)

_OUTPUT_MARKERS = (
    "保存到文件",
    "输出到文件",
    "output filename",
    "output path",
    "output file name",
    "output file",
    "输出文件名",
    "生成文件",
    "写入文件",
    "result file",
    "answer file",
    "final file",
    "保存为",
    "保存到",
    "保存至",
    "保存成",
    "另存为",
    "写入到",
    "写入至",
    "写进",
    "写到",
    "写入",
    "输出为",
    "输出到",
    "输出至",
    "存到",
    "输出文件",
    "输出路径",
    "输出",
    "生成",
    "创建",
    "写一个",
    "写出",
    "导出为",
    "导出到",
    "导出",
    "转换为",
    "转换到",
    "转为",
    "转成",
    "交付",
    "提交",
    "存放",
    "放到",
    "放在",
    "放入",
    "存为",
    "filename",
    "file name",
    "save as",
    "save to",
    "saved to",
    "write into",
    "write to",
    "write",
    "create",
    "generate",
    "produce",
    "export",
    "deliver",
    "deliverable",
    "deliverables",
    "submit",
    "store in",
    "stored in",
    "place in",
    "placed in",
    "put in",
    "put into",
    "output to",
    "outputs",
    "output",
)
_INPUT_MARKERS = (
    "输入文件名",
    "读取",
    "读入",
    "打开",
    "输入文件",
    "输入路径",
    "输入",
    "附件",
    "参考",
    "源文件",
    "从",
    "input file name",
    "input filename",
    "input file",
    "read",
    "reads",
    "reading",
    "load",
    "loaded",
    "opening",
    "open",
    "input",
    "source file",
    "source",
    "attachment",
    "attached",
    "using",
    "use",
    "from",
    "given",
    "provided",
    "based on",
)

_POST_OUTPUT_MARKERS = (
    "作为输出文件",
    "作为输出",
    "作为交付文件",
    "作为交付",
    "作为结果文件",
    "作为最终结果",
    "作为最终文件",
    "作为答案文件",
    "是输出文件",
    "为输出文件",
    "是交付文件",
    "为交付文件",
    "是结果文件",
    "为结果文件",
    "是最终文件",
    "为最终文件",
    "必须交付",
    "需要交付",
    "待交付",
    "待提交",
    "as the output file",
    "as an output file",
    "as output",
    "as the output",
    "as the deliverable",
    "as a deliverable",
    "is the deliverable",
    "is the output file",
    "is the output",
    "must be submitted",
    "to be submitted",
    "must be written",
    "should be written",
    "is required",
    "is the required output",
)

_NEGATION_RE = re.compile(
    r"(?:不要|无需|不需要|不用|禁止|不得|不能|请勿|切勿|别|"
    r"do\s+not|don't|never|without|avoid|skip|not\s+required|no\s+need|optional)"
    r"[^。.;\n]{0,16}$",
    re.IGNORECASE,
)

_PATH_LEADIN_PATTERNS = (
    re.compile(r"^[\s:：=＝,，@#`'\"“”‘’「」『』【】《》()（）\[\]{}<>—\-]+"),
    re.compile(
        r"^(?:名为|命名为|叫做|叫|名称为|名字为|标题为|题为|"
        r"文件名为|文件名是|文件名称是|文件路径为|文件路径是|"
        r"输出文件名为|输出文件为|路径为|路径是|"
        r"为|是|到|至|一个|一份|一张|一条|个|份|张|条|"
        r")\s*",
        re.IGNORECASE,
    ),
    re.compile(
        r"^(?:the|a|an|is|are|be|named|called|name|to|as|at|into)"
        r"(?=\s|[:：=])",
        re.IGNORECASE,
    ),
    # "write the report to out/final report.txt": after the leading article
    # and connective are removed, a narrative phrase may still precede the
    # path.  Only cut at a connector followed by whitespace, so ordinary
    # filenames such as "at.txt" or "to-do.txt" are not damaged.
    re.compile(r"^.*?\b(?:to|into|as|at|named|called)\s+", re.IGNORECASE),
    re.compile(r"^(?:文件|file)(?=\s|[:：])", re.IGNORECASE),
)

_MARKED_PATH_RE = re.compile(
    rf"(?P<path>[^\r\n。！？!?；;，,]+?\.{_EXT})(?![\w])",
    re.IGNORECASE,
)

_FILE_NOUN_HINT_RE = re.compile(
    r"(?:文件(?:名|路径|名称)?|file(?:name| name| path)?)"
    r"(?=\s|[:：=]|为|是|as\b|to\b)"
    r"\s*(?:为|是|as|to|[:：=])?\s*",
    re.IGNORECASE,
)

_UNRESOLVED_OUTPUT_RE = (
    re.compile(
        r"(?:保存到|保存至|保存成|保存为|保存在|另存为|"
        r"写入到|写入至|写到|写进|写入|输出到|输出至|输出为|"
        r"导出到|导出至|导出为|存到|存为|存放|放到|放在|存入|转存)"
        r"[^。！？!?\n]{0,24}?"
        r"(?:文件|文件路径|文件名|目录|文件夹|路径|磁盘|本地|工作目录)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:生成|创建|制作|建立|交付|提交|产出|编写|写出)"
        r"[^。！？!?\n]{0,24}?"
        r"(?:文件|文件路径|文件名|目录|文件夹|路径|磁盘|工作目录)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:save|saved|write|written|output|export|deliver|submit|"
        r"create|generate|produce)"
        r"[^.!?\n]{0,36}?"
        r"\b(?:file|filename|file name|path|directory|folder|disk|"
        r"deliverable|deliverables)\b",
        re.IGNORECASE,
    ),
)

# A file mention in an explanatory, definitional, or code-tutorial prompt is
# not itself a deliverable.  These cues deliberately describe the *request
# form* (question / explanation / code example) instead of the bare verbs
# "write" or "save", because those verbs also occur in real delivery tasks.
_INFORMATIONAL_START_RE = re.compile(
    r"^(?:"
    r"(?:请问)?(?:请)?(?:简要|简单|详细)?"
    r"(?:解释|说明|介绍|讲解|概述|简述|总结|归纳|比较|对比|辨析)"
    r"|(?:请问)?(?:如何|怎么|怎样|为什么|为何|什么是)"
    r"|(?:please\s+)?(?:explain|describe|summarize|summarise|define|discuss|"
    r"compare|contrast|outline)\b"
    r"|(?:can|could|would|will)\s+you\s+(?:explain|describe|summarize|"
    r"summarise|define|discuss|compare|outline|tell)\b"
    r"|(?:what|why|how|which|when|where|who)\b"
    r"|i\s+(?:want|would\s+like)\s+to\s+know\b"
    r")",
    re.IGNORECASE,
)

_CODE_TUTORIAL_RE = re.compile(
    r"(?:编写|写|实现|给出|提供|展示|演示|举|编)[^。！？!?\n]{0,16}?"
    r"(?:函数|方法|代码|脚本|程序|类|示例|例子|伪代码|片段)"
    r"|(?:write|implement|show|give|provide|demonstrate|create|build|develop)\b"
    r"[^.!?\n]{0,40}?\b(?:function|method|code|snippet|script|program|class|"
    r"example|demo|pseudocode|sample)\b",
    re.IGNORECASE,
)

_QUESTION_PREFIX_RE = re.compile(
    r"(?:如何|怎么|怎样|为什么|为何)"
    r"|\bhow\s+(?:do|does|can|should|would|to)\b"
    r"|\bwhat\s+(?:does|is|are)\b"
    r"|\bwhy\b",
    re.IGNORECASE,
)

_FILE_CONCEPT_RE = re.compile(
    r"(?:的含义|是什么意思|是什么|什么意思|的用法|怎么用|的用途|的作用|"
    r"的概念|的定义|\b(?:mean|means|meaning|definition|concept|usage|"
    r"stands\s+for)\b)",
    re.IGNORECASE,
)

# A path may put ASCII-separated direct children in prose "output 目录下的
# report.txt" or "output 文件夹里的 report.txt".  Expand the base span to the
# directory word so the directory name itself is protected from marker scans.
_DIRECTORY_REFERENCE_RE = re.compile(
    r"(?P<dir>[A-Za-z0-9_.-]+)\s*(?:目录|文件夹)\s*"
    r"(?:下|中|里|内)?\s*(?:的)?\s*$"
)

_CJK_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff]")
_DESCRIPTION_PREFIX_RE = re.compile(
    r"\b(?:the|a|an|report|reports|file|files|document|documents|page|pages|"
    r"deliverable|deliverables|output|outputs|spreadsheet|presentation|"
    r"pdf|html|excel|word|csv|text)\b",
    re.IGNORECASE,
)


def _clean_path_token(value: str) -> str:
    cleaned = value.strip().strip("`'\"“”‘’「」『』")
    while cleaned[:1] in "([{<（【《「『":
        cleaned = cleaned[1:]
    return cleaned.rstrip(".,;:!?)]}>）】》」』").strip()


def _file_spans(text: str) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []
    for match in _FILE_RE.finditer(text):
        for group in ("bracketed", "quoted", "bare"):
            raw = match.group(group)
            if raw is not None:
                start = match.start(group)
                end = match.end(group)
                break
        else:
            continue
        path = _clean_path_token(raw)
        if not path:
            continue
        context = text[max(0, match.start() - 8):match.start()].lower()
        if "://" in path or path.lower().startswith("www.") or "://" in context:
            continue
        spans.append((start, end, path))
    return spans


def _expand_directory_phrase_spans(
    text: str,
    spans: list[tuple[int, int, str]],
) -> list[tuple[int, int, str]]:
    """Turn ``output 目录下的 report.txt`` into ``output/report.txt``."""
    expanded: list[tuple[int, int, str]] = []
    for start, end, path in spans:
        match = _DIRECTORY_REFERENCE_RE.search(text[:start])
        if match:
            dirname = match.group("dir")
            expanded.append((match.start("dir"), end, f"{dirname}/{path}"))
        else:
            expanded.append((start, end, path))
    return expanded


def _drop_description_prefixed_extras(
    text: str,
    extras: list[tuple[int, int, str]],
    base_spans: list[tuple[int, int, str]],
) -> list[tuple[int, int, str]]:
    """Do not let a wider verb-adjacent guess swallow the real base filename.

    For "请生成PDF格式的报告 final.pdf。" the base regex already finds
    ``final.pdf`` while the marker parser guesses ``PDF格式的报告 final.pdf``.
    A guess without any path separator that contains a valid base path and a
    descriptive prefix is discarded.  Genuine slash paths such as
    ``output/final report.txt`` are kept, and a real spaced filename such as
    ``final report.txt`` (ASCII prefix, no descriptive token) is preserved.
    """
    kept: list[tuple[int, int, str]] = []
    for start, end, path in extras:
        discard = False
        for base_start, base_end, base_path in base_spans:
            if not (start <= base_start and base_end <= end):
                continue
            if path.casefold() == base_path.casefold():
                continue
            if "/" in path or "\\" in path:
                continue
            prefix = text[start:base_start]
            if (
                not prefix.strip()
                or _CJK_RE.search(path)
                or _DESCRIPTION_PREFIX_RE.search(prefix)
            ):
                discard = True
                break
        if not discard:
            kept.append((start, end, path))
    return kept


def _strip_path_leadin(value: str) -> str:
    stripped = value
    while True:
        previous = stripped
        for pattern in _PATH_LEADIN_PATTERNS:
            stripped = pattern.sub("", stripped, count=1)
        if stripped == previous:
            return stripped


def _marker_adjacent_file_spans(
    text: str,
    events: list[tuple[int, int, str]],
) -> list[tuple[int, int, str]]:
    """Recover full paths after output markers without restricting them to ASCII.

    The legacy bare pattern only accepts ASCII path segments and therefore
    truncates paths such as ``results/final report.txt`` or fails entirely on
    ``results/最终报告.txt``.  Output markers already tell us that the following
    sentence region is intended to name a deliverable, so parse the path from
    that region up to the next marker/sentence boundary.
    """
    output_events = [event for event in events if event[2] == "output"]
    if not output_events:
        return []
    # At the same start position, prefer the most specific marker (for example
    # 保存到 over 保存, or 输出文件名 over 输出).
    specific_events = [
        event
        for event in output_events
        if not any(
            other[0] <= event[0]
            and other[1] >= event[1]
            and (other[0], other[1]) != (event[0], event[1])
            for other in output_events
        )
    ]
    event_starts = sorted({event[0] for event in events})
    spans: list[tuple[int, int, str]] = []
    for start, end, _kind in specific_events:
        if _output_marker_is_negated(text, start):
            continue
        limit = len(text)
        for next_start in event_starts:
            if next_start >= end:
                limit = min(limit, next_start)
                break
        tail = text[end:limit]
        sentence_end = re.search(r"[\r\n。！？!?；;]", tail)
        if sentence_end:
            tail = tail[:sentence_end.start()]
        cleaned_tail = _strip_path_leadin(tail)
        if not cleaned_tail:
            continue
        offset = len(tail) - len(cleaned_tail)
        # Descriptive phrases such as "一个销售数据 Excel 文件 sales.xlsx"
        # or "a plain text file report.txt" appear after a generic verb.
        # The deliverable path starts after the file noun hint.
        hints = list(_FILE_NOUN_HINT_RE.finditer(cleaned_tail))
        if hints:
            hint = hints[-1]
            if 0 < hint.end() < len(cleaned_tail):
                offset += hint.end()
                cleaned_tail = cleaned_tail[hint.end():]
        match = _MARKED_PATH_RE.match(cleaned_tail)
        if not match:
            continue
        raw = match.group("path")
        path = _clean_path_token(raw)
        if not path:
            continue
        context = text[max(0, start - 8):start].lower()
        if "://" in path or path.lower().startswith("www.") or "://" in context:
            continue
        spans.append((end + offset + match.start("path"), end + offset + match.end("path"), path))
    return spans


def _merge_file_spans(
    spans: list[tuple[int, int, str]],
) -> list[tuple[int, int, str]]:
    """Keep the widest non-overlapping span at each path location.

    For ``results/final report.txt`` the old regex finds only the tail
    ``report.txt``; once the full path is recovered the shorter, contained
    match must not appear as a second required deliverable.
    """
    kept: list[tuple[int, int, str]] = []
    for span in sorted(spans, key=lambda item: (item[0], -(item[1] - item[0]))):
        if any(
            existing_start <= span[0] and span[1] <= existing_end
            for existing_start, existing_end, _ in kept
        ):
            continue
        kept.append(span)
    return kept


def _marker_pattern(marker: str) -> re.Pattern[str]:
    if marker.isascii():
        body = r"\s+".join(re.escape(part) for part in marker.split())
        return re.compile(rf"(?<![A-Za-z]){body}(?![A-Za-z])", re.IGNORECASE)
    return re.compile(re.escape(marker))


def _marker_events(
    text: str,
    file_spans: list[tuple[int, int, str]],
) -> list[tuple[int, int, str]]:
    events: list[tuple[int, int, str]] = []
    for kind, markers in (
        ("output", _OUTPUT_MARKERS),
        ("input", _INPUT_MARKERS),
        ("post_output", _POST_OUTPUT_MARKERS),
    ):
        for marker in markers:
            for match in _marker_pattern(marker).finditer(text):
                start, end = match.span()
                if any(start < file_end and end > file_start
                       for file_start, file_end, _ in file_spans):
                    continue
                # A directory component such as ``output/final report.txt`` is
                # not an output marker.  Without this guard, the word
                # "output" truncates the path recovered from the real verb.
                if (end < len(text) and text[end] in "/\\") or (
                    start > 0 and text[start - 1] in "/\\"
                ):
                    continue
                events.append((start, end, kind))
    return events


def _output_marker_is_negated(text: str, start: int) -> bool:
    return bool(_NEGATION_RE.search(text[max(0, start - 40):start]))


def required_output_paths(prompt: str) -> tuple[str, ...]:
    """Extract files the prompt explicitly asks the agent to create/deliver."""
    text = prompt or ""
    base_spans = _expand_directory_phrase_spans(text, _file_spans(text))
    events = _marker_events(text, base_spans)
    extras = _marker_adjacent_file_spans(text, events)
    extras = _drop_description_prefixed_extras(text, extras, base_spans)
    spans = _merge_file_spans(
        base_spans + extras
    )
    if not spans:
        return ()
    required: list[str] = []
    seen: set[str] = set()
    for file_start, _file_end, raw in spans:
        before = [
            event for event in events
            if event[1] <= file_start and file_start - event[1] <= 260
        ]
        after = [
            event for event in events
            if event[2] == "post_output"
            and event[0] >= _file_end
            and event[0] - _file_end <= 60
        ]
        chosen: tuple[int, int, str] | None = None
        if before:
            chosen = max(
                before,
                key=lambda event: (event[1], event[1] - event[0]),
            )
        if after:
            later = min(
                after,
                key=lambda event: (event[0], event[1] - event[0]),
            )
            if chosen is None:
                chosen = later
            elif chosen[2] == "input" and later[0] - _file_end < file_start - chosen[1]:
                chosen = later
        if chosen is None:
            continue
        start, _end, kind = chosen
        if kind not in {"output", "post_output"}:
            continue
        if _output_marker_is_negated(text, start):
            continue
        key = raw.replace("\\", "/").casefold()
        if key in seen:
            continue
        seen.add(key)
        required.append(raw)
    return tuple(required)


def _informational_file_mention(
    text: str,
    match: re.Match[str],
) -> bool:
    """Whether a file verb in this prompt is a concept/tutorial reference."""
    stripped = text.lstrip()
    if _INFORMATIONAL_START_RE.match(stripped):
        return True
    if _CODE_TUTORIAL_RE.search(text):
        return True
    before = text[:match.start()]
    if _QUESTION_PREFIX_RE.search(before):
        return True
    return bool(
        _FILE_CONCEPT_RE.search(text[match.start():match.end() + 32])
    )


def _output_requirement_unresolved(prompt: str) -> bool:
    """Whether the prompt asks for a file but no parseable path was found."""
    text = prompt or ""
    for pattern in _UNRESOLVED_OUTPUT_RE:
        for match in pattern.finditer(text):
            if _output_marker_is_negated(text, match.start()):
                continue
            if _informational_file_mention(text, match):
                continue
            return True
    return False


def _is_absolute_or_drive(raw: str) -> bool:
    if raw.startswith(("/", "\\")):
        return True
    try:
        windows = PureWindowsPath(raw)
        if windows.is_absolute() or windows.drive:
            return True
        if PurePosixPath(raw).is_absolute():
            return True
    except ValueError:
        return True
    return False


def _readable_file_size(path: Path) -> int | None:
    try:
        if not path.is_file():
            return None
        with path.open("rb") as handle:
            handle.read(1)
        return path.stat().st_size
    except OSError:
        return None


def _workspace_relative_key(path: Path, workspace: Path) -> str:
    try:
        return path.relative_to(workspace).as_posix().casefold()
    except ValueError:
        return str(path).casefold()


def _resolve_required(raw: str, workspace: Path) -> tuple[Path | None, str | None]:
    try:
        candidate = Path(os.path.expanduser(raw))
        if not candidate.is_absolute():
            candidate = workspace / candidate
        candidate = candidate.resolve()
    except (OSError, RuntimeError, ValueError):
        return None, f"无法解析题目要求的交付路径: {raw!r}"
    try:
        candidate.relative_to(workspace)
    except ValueError:
        return None, f"题目要求的交付文件不在工作目录内: {raw!r}"
    return candidate, None


class OutputVerifier:
    """Reject missing, escaping, unreadable, or unreferenced output files."""

    name = "outputs"

    def applies(self, context: VerificationContext) -> bool:
        prompt = context.prompt or ""
        return (
            bool(context.outputs)
            or bool(required_output_paths(prompt))
            or _output_requirement_unresolved(prompt)
        )

    def verify(self, context: VerificationContext) -> VerifierResult:
        workspace_value = context.workspace
        prompt = context.prompt or ""
        required = required_output_paths(prompt)
        unresolved_requirement = (
            not required and _output_requirement_unresolved(prompt)
        )
        if workspace_value is None:
            return VerifierResult(
                self.name,
                "blocked",
                ("输出验收缺少工作目录；无法核对交付文件",),
                {"required": list(required)},
            )
        workspace = Path(workspace_value).resolve()
        guard = WorkspaceGuard(workspace)
        errors: list[str] = []
        listed: dict[str, str] = {}
        outputs = context.outputs
        if not isinstance(outputs, (list, tuple)):
            return VerifierResult(
                self.name,
                "blocked",
                ("outputs 必须是数组",),
            )
        if unresolved_requirement and not outputs:
            errors.append(
                "题目明确要求生成、保存或交付文件，但无法可靠解析文件名；"
                "不能只把答案写在 answer 中并让 outputs 为空。请实际生成文件，"
                "并在 outputs 中列出相对工作目录的交付文件路径。"
            )
        if len(outputs) > MAX_OUTPUTS:
            errors.append(
                f"outputs 数量 {len(outputs)} 超过上限 {MAX_OUTPUTS}"
            )
        total_size = 0
        for index, item in enumerate(outputs, 1):
            if not isinstance(item, dict):
                errors.append(f"outputs[{index}] 不是对象")
                continue
            raw = item.get("path")
            if not isinstance(raw, str) or not raw.strip():
                errors.append(f"outputs[{index}] 缺少非空 path")
                continue
            raw = raw.strip()
            if "\x00" in raw or ":" in raw or _is_absolute_or_drive(raw):
                errors.append(
                    f"outputs 路径必须是工作目录内的相对路径，不能是绝对路径或盘符路径: {raw!r}"
                )
                continue
            parts = [part for part in raw.replace("\\", "/").split("/") if part]
            if any(part == ".." for part in parts):
                errors.append(f"outputs 路径不能通过 '..' 越过工作目录: {raw!r}")
                continue
            parts = [part for part in parts if part != "."]
            if not parts:
                errors.append(f"outputs 路径无效: {raw!r}")
                continue
            candidate = (workspace.joinpath(*parts)).resolve()
            try:
                display = candidate.relative_to(workspace).as_posix()
            except ValueError:
                errors.append(f"outputs 路径越出工作目录: {raw!r}")
                continue
            if guard.is_protected(candidate):
                errors.append(f"outputs 不能提交受保护的轨迹文件: {display}")
                continue
            size = _readable_file_size(candidate)
            if size is None:
                errors.append(
                    f"outputs 文件不存在、不是普通文件或不可读: {display}"
                )
                continue
            if total_size + size > MAX_OUTPUT_BYTES_TOTAL:
                errors.append("outputs 文件总大小超过平台上限")
                continue
            total_size += size
            listed[_workspace_relative_key(candidate, workspace)] = display

        for raw in required:
            candidate, error = _resolve_required(raw, workspace)
            if error:
                errors.append(error)
                continue
            if guard.is_protected(candidate):
                errors.append(f"题目指定的交付文件属于受保护路径: {raw!r}")
                continue
            if _readable_file_size(candidate) is None:
                errors.append(
                    f"题目指定的交付文件不存在或不可读: {raw!r}"
                )
                continue
            key = _workspace_relative_key(candidate, workspace)
            if key not in listed:
                errors.append(
                    f"题目指定的交付文件未列入 outputs: {raw!r}"
                )

        if errors:
            return VerifierResult(
                self.name,
                "blocked",
                tuple(errors),
                {
                    "required": list(required),
                    "verified_outputs": list(listed.values()),
                },
            )
        return VerifierResult(
            self.name,
            "passed",
            details={
                "required": list(required),
                "verified_outputs": list(listed.values()),
            },
        )


__all__ = ["OutputVerifier", "required_output_paths"]
