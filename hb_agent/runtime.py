from __future__ import annotations

import hashlib
import json
import platform as py_platform
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__
from .connectors import ConnectorRegistry
from .history import HistoryResolver
from .platform_registry import PlatformRegistry
from .prompt import build_system_prompt
from .research import ResearchEngine
from .skills import SkillRegistry
from .time_policy import (
    LOCAL_COMPUTE_DEFAULT_TIMEOUT,
    SKILL_TIME_EXTENSIONS,
    TimePolicy,
)
from .tool_registry import tool_names
from .tools import Toolbox
from .verification import CompletionGate
from .webtools import WebClient


@dataclass
class Runtime:
    toolbox: Toolbox
    system_prompt: str
    tool_schemas: list[dict[str, Any]]
    manifest: dict[str, Any]
    skill_registry: SkillRegistry
    connector_registry: ConnectorRegistry
    time_policy: TimePolicy
    completion_gate: CompletionGate


def _digest(value: Any) -> str:
    text = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build_runtime(
    cwd: Path,
    allow_outside: bool = False,
    *,
    skill_registry: SkillRegistry | None = None,
    connector_registry: ConnectorRegistry | None = None,
    time_policy: TimePolicy | None = None,
    completion_gate: CompletionGate | None = None,
) -> Runtime:
    """Assemble the built-in agent components explicitly at the application boundary."""
    policy = time_policy if time_policy is not None else TimePolicy.resolve()
    web = WebClient()
    platform_registry = PlatformRegistry.default(web)
    research = ResearchEngine(web)
    history = HistoryResolver(web, platform_registry)
    skills = (
        skill_registry
        if skill_registry is not None
        else SkillRegistry.from_environment()
    )
    connectors = (
        connector_registry
        if connector_registry is not None
        else ConnectorRegistry.from_environment()
    )
    gate = completion_gate if completion_gate is not None else CompletionGate()
    toolbox = Toolbox(
        cwd,
        allow_outside,
        web=web,
        research=research,
        platform_registry=platform_registry,
        history=history,
        skill_registry=skills,
        connector_registry=connectors,
    )
    system_prompt = build_system_prompt(
        platform_registry.prompt_guidance(),
        skills.prompt_guidance(),
    )
    schemas = toolbox.tool_schemas()
    capabilities = platform_registry.capabilities()
    platforms = [
        {
            "platform": record.get("platform"),
            "actions": list(record.get("actions", [])),
        }
        for record in capabilities.get("platforms", [])
        if isinstance(record, dict)
    ]
    manifest = {
        "agent_version": __version__,
        "python_version": py_platform.python_version(),
        "python_implementation": py_platform.python_implementation(),
        "system": py_platform.system(),
        "tool_names": sorted(tool_names(schemas)),
        "platform_actions": platforms,
        "skills": skills.manifest(),
        "skill_errors": list(skills.errors),
        "connectors": connectors.manifest(),
        "connector_errors": list(connectors.errors),
        "time": {
            "profile": policy.profile,
            "budget_seconds": policy.time_budget,
            "final_reserve_seconds": policy.final_reserve,
            "skill_extensions": {
                name: {
                    "budget_seconds": budget,
                    "final_reserve_seconds": reserve,
                }
                for name, (budget, reserve) in sorted(
                    SKILL_TIME_EXTENSIONS.items()
                )
            },
            "tool_limits": {
                "web_search_seconds": web.search_timeout,
                "web_fetch_seconds": web.fetch_timeout,
                "web_archive_seconds": web.archive_timeout,
                "research_seconds": research.timeout_seconds,
                "local_compute_default_seconds": LOCAL_COMPUTE_DEFAULT_TIMEOUT,
                "local_compute_max": "remaining_budget",
            },
        },
        "tool_schema_sha256": _digest(schemas),
        "system_prompt_sha256": hashlib.sha256(
            system_prompt.encode("utf-8")
        ).hexdigest(),
        "verifiers": list(gate.registry.names()),
    }
    return Runtime(
        toolbox=toolbox,
        system_prompt=system_prompt,
        tool_schemas=schemas,
        manifest=manifest,
        skill_registry=skills,
        connector_registry=connectors,
        time_policy=policy,
        completion_gate=gate,
    )
