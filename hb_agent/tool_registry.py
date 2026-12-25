from __future__ import annotations

import copy
from typing import Any

from .connectors import ConnectorRegistry
from .history import HISTORY_TOOL_SCHEMAS
from .platform_registry import PlatformRegistry
from .research import RESEARCH_TOOL_SCHEMAS
from .skills import LOAD_SKILL_SCHEMA, SkillRegistry
from .webtools import WEB_TOOL_SCHEMAS

BASE_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "list_dir",
            "description": "列出任务工作目录下的文件和子目录。",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "相对工作目录的目录路径，默认 .",
                    }
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "读取工作目录内的 UTF-8 文本文件，可以分段工作。",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "文件路径，相对工作目录或工作目录内绝对路径",
                    }
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": "在工作目录内创建或覆盖 UTF-8 文本文件，并自动创建父目录。",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "文件路径"},
                    "content": {"type": "string", "description": "完整文件内容"},
                },
                "required": ["path", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_python",
            "description": (
                "用 Python 解释器执行代码。适合生成/解析 Office 文件、"
                "数据处理、复杂计算和运行脚本。注意：每次调用都是全新子进程，"
                "上一次调用的变量和 import 不会保留；跨步骤复用的数据请写入工作目录文件，"
                "或把完整逻辑写进同一个脚本一次运行（长计算可设更大 timeout 或写成 .py 文件执行）。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "code": {"type": "string", "description": "要执行的 Python 代码"},
                    "timeout": {
                        "type": "integer",
                        "description": "超时秒数，默认 15；上限为当前任务剩余预算",
                    },
                },
                "required": ["code"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_shell",
            "description": (
                "在工作目录运行 PowerShell（Windows）或其他 shell 命令。"
                "适合查看文件、安装/运行工具和批量操作。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "要执行的命令"},
                    "timeout": {
                        "type": "integer",
                        "description": "超时秒数，默认 15；上限为当前任务剩余预算",
                    },
                },
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "finish",
            "description": (
                "完成当前任务。交付文件后调用；回答必须简洁说明结果。"
                "有可核验证据或可重放 proof 支撑时先给结论再给依据，不要用“无法确认”"
                "掩盖已经可以验证的结论；但启发式候选、猜测或未验证证据只能明确标为"
                "partial/不确定，不能当作精确答案。只有无候选、证据冲突无法消解或"
                "无法完成验证时才说明不确定性或缺口。"
                "可选 status 用于显式声明收尾性质：exact（确定性结论）或 partial"
                "（存在未验证候选/缺口；文本中未写“partial”也按 partial 处理）。"
                "outputs 列出所有需要提交的文件及文字简介：若题目要求把结果写入文件"
                "（如 result5.json / answer.txt）或交付脚本、报告，必须先用 write_file 或 run_python"
                "在工作目录真实生成文件，再在 outputs 中列出相对路径，不能只在 answer 里回答而传 []。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "answer": {
                        "type": "string",
                        "description": "最终给用户的回答，不能为空",
                    },
                    "outputs": {
                        "type": "array",
                        "description": (
                            "交付文件列表（path 必须是工作目录内的相对路径，禁止绝对路径或盘符）；"
                            "确实无任何文件交付时才传 []"
                        ),
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": {
                                    "type": "string",
                                    "description": "文件路径，相对工作目录（如 result5.json 或 out/report.md）",
                                },
                                "content": {
                                    "type": "string",
                                    "description": "非空文字简介，说明文件包含什么结果",
                                },
                            },
                            "required": ["path", "content"],
                        },
                    },
                    "status": {
                        "type": "string",
                        "enum": ["exact", "partial"],
                        "description": (
                            "可选收尾状态。exact 表示给出确定性结论；partial 表示仍有"
                            "未验证候选或证据缺口。"
                        ),
                    },
                },
                "required": ["answer", "outputs"],
            },
        },
    },
]

BASE_TOOL_SCHEMAS.extend(WEB_TOOL_SCHEMAS)
BASE_TOOL_SCHEMAS.extend(RESEARCH_TOOL_SCHEMAS)
BASE_TOOL_SCHEMAS.extend(HISTORY_TOOL_SCHEMAS)


def build_tool_schemas(
    platform_registry: PlatformRegistry,
    *,
    skill_registry: SkillRegistry | None = None,
    connector_registry: ConnectorRegistry | None = None,
) -> list[dict[str, Any]]:
    """Build model-facing schemas from the live capability registries."""
    schemas = [
        copy.deepcopy(item)
        for item in BASE_TOOL_SCHEMAS
        if item.get("function", {}).get("name") != "platform"
    ]
    schemas.append(platform_registry.tool_schema())
    if skill_registry is not None and skill_registry.has_skills():
        schemas.append(copy.deepcopy(LOAD_SKILL_SCHEMA))
    if connector_registry is not None and connector_registry.has_connectors():
        schemas.extend(copy.deepcopy(connector_registry.tool_schemas()))

    seen: set[str] = set()
    for schema in schemas:
        name = schema.get("function", {}).get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("工具 schema 缺少有效的 function.name")
        if name in seen:
            raise ValueError(f"工具名称冲突: {name}")
        seen.add(name)
    return schemas


def tool_names(schemas: list[dict[str, Any]]) -> frozenset[str]:
    names = {
        schema.get("function", {}).get("name")
        for schema in schemas
    }
    return frozenset(name for name in names if isinstance(name, str) and name)
