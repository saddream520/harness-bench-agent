from __future__ import annotations

import copy
from typing import Any

from .history import HISTORY_TOOL_SCHEMAS
from .platform_registry import PlatformRegistry
from .research import RESEARCH_TOOL_SCHEMAS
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
                "数据处理、复杂计算和运行脚本。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "code": {"type": "string", "description": "要执行的 Python 代码"},
                    "timeout": {
                        "type": "integer",
                        "description": "超时秒数，1-60，默认 15",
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
                        "description": "超时秒数，1-60，默认 15",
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
                "有可支持的最佳候选时必须先给结论再给依据，不要用“无法确认”"
                "掩盖已有候选；只有无候选或同口径证据冲突无法消解时才说明不确定性。"
                "outputs 列出所有需要提交的文件及文字简介。"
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
                        "description": "交付文件列表，无文件时传 []",
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": {
                                    "type": "string",
                                    "description": "文件路径，相对工作目录",
                                },
                                "content": {
                                    "type": "string",
                                    "description": "文件内容的文字简介",
                                },
                            },
                            "required": ["path", "content"],
                        },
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


def build_tool_schemas(platform_registry: PlatformRegistry) -> list[dict[str, Any]]:
    """Build the model-facing schemas from the live platform adapter registry."""
    schemas = [
        copy.deepcopy(item)
        for item in BASE_TOOL_SCHEMAS
        if item.get("function", {}).get("name") != "platform"
    ]
    schemas.append(platform_registry.tool_schema())
    return schemas


def tool_names(schemas: list[dict[str, Any]]) -> frozenset[str]:
    names = {
        schema.get("function", {}).get("name")
        for schema in schemas
    }
    return frozenset(name for name in names if isinstance(name, str) and name)
