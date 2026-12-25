from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from hb_agent.connectors import ConnectorRegistry
from hb_agent.platform_registry import PlatformRegistry
from hb_agent.runtime import build_runtime
from hb_agent.skills import SkillRegistry
from hb_agent.time_policy import TimePolicy
from hb_agent.tool_registry import build_tool_schemas
from hb_agent.tools import Toolbox


class RuntimeTests(unittest.TestCase):
    def test_import_does_not_construct_registry_or_static_schemas(self) -> None:
        script = """
from unittest.mock import patch
from hb_agent.platform_registry import PlatformRegistry

def fail_default(*args, **kwargs):
    raise AssertionError("import-time default registry")

with patch.object(PlatformRegistry, "default", side_effect=fail_default):
    import hb_agent.agent as agent
    import hb_agent.main as main
    import hb_agent.prompt as prompt
    import hb_agent.runtime as runtime
    import hb_agent.tool_registry as tool_registry
    import hb_agent.tools as tools

assert not hasattr(tools, "TOOL_SCHEMAS")
assert not hasattr(prompt, "SYSTEM_PROMPT")
assert not hasattr(tool_registry, "TOOL_SCHEMAS")
assert hasattr(tool_registry, "BASE_TOOL_SCHEMAS")
print("import-ok")
"""
        root = Path(__file__).resolve().parents[1]
        completed = subprocess.run(
            [sys.executable, "-c", script],
            cwd=root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("import-ok", completed.stdout)

    def test_build_runtime_assembles_prompt_schemas_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            cwd = Path(temp_dir)
            runtime = build_runtime(cwd)
            again = build_runtime(cwd)

            self.assertEqual(
                runtime.toolbox.tool_schemas(),
                runtime.tool_schemas,
            )
            self.assertEqual(runtime.tool_schemas, again.tool_schemas)
            self.assertEqual(runtime.system_prompt, again.system_prompt)
            self.assertEqual(runtime.manifest, again.manifest)
            names = {
                item["function"]["name"]
                for item in runtime.tool_schemas
            }
            self.assertIn("finish", names)
            self.assertIn("platform", names)
            self.assertEqual(
                sorted(names),
                runtime.manifest["tool_names"],
            )
            self.assertEqual(
                runtime.manifest["platform_actions"],
                [
                    {
                        "platform": record["platform"],
                        "actions": list(record["actions"]),
                    }
                    for record in runtime.toolbox.platform_registry.capabilities()[
                        "platforms"
                    ]
                ],
            )
            self.assertEqual(len(runtime.manifest["tool_schema_sha256"]), 64)
            self.assertEqual(len(runtime.manifest["system_prompt_sha256"]), 64)
            json.dumps(runtime.manifest, ensure_ascii=False)

    def test_toolbox_accepts_injected_dependencies(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            marker = object()
            registry = PlatformRegistry(marker)
            toolbox = Toolbox(
                Path(temp_dir),
                web=marker,  # type: ignore[arg-type]
                research=marker,  # type: ignore[arg-type]
                platform_registry=registry,
                history=marker,  # type: ignore[arg-type]
            )
            self.assertIs(toolbox.web, marker)
            self.assertIs(toolbox.research, marker)
            self.assertIs(toolbox.platform_registry, registry)
            self.assertIs(toolbox.history, marker)
            self.assertEqual(
                toolbox.tool_schemas(),
                build_tool_schemas(registry),
            )

    def test_manifest_exposes_profile_budget_reserve_and_tool_limits(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            policy = TimePolicy("general", 900.0, 60.0)
            runtime = build_runtime(Path(temp_dir), time_policy=policy)
            time_info = runtime.manifest["time"]
            self.assertIs(runtime.time_policy, policy)
            self.assertEqual(time_info["profile"], "general")
            self.assertEqual(time_info["budget_seconds"], 900.0)
            self.assertEqual(time_info["final_reserve_seconds"], 60.0)
            self.assertEqual(
                time_info["skill_extensions"],
                {
                    "cryptanalysis": {
                        "budget_seconds": 570.0,
                        "final_reserve_seconds": 45.0,
                    }
                },
            )
            limits = time_info["tool_limits"]
            self.assertEqual(
                limits["web_search_seconds"],
                runtime.toolbox.web.search_timeout,
            )
            self.assertEqual(
                limits["web_fetch_seconds"],
                runtime.toolbox.web.fetch_timeout,
            )
            self.assertEqual(
                limits["web_archive_seconds"],
                runtime.toolbox.web.archive_timeout,
            )
            self.assertEqual(
                limits["research_seconds"],
                runtime.toolbox.research.timeout_seconds,
            )
            self.assertEqual(limits["local_compute_default_seconds"], 15)
            self.assertEqual(limits["local_compute_max"], "remaining_budget")

            crypto_policy = TimePolicy.resolve(task_kind="cryptanalysis")
            crypto_runtime = build_runtime(
                Path(temp_dir),
                time_policy=crypto_policy,
            )
            self.assertEqual(
                crypto_runtime.manifest["time"]["budget_seconds"],
                570.0,
            )
            self.assertEqual(
                crypto_runtime.manifest["time"]["final_reserve_seconds"],
                45.0,
            )

    def test_runtime_injects_skill_metadata_and_loads_body_on_demand(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            cwd = Path(temp_dir)
            skill_root = cwd / "skills"
            skill_dir = skill_root / "demo_skill"
            skill_dir.mkdir(parents=True)
            (skill_dir / "skill.json").write_text(
                json.dumps(
                    {
                        "name": "demo_skill",
                        "version": "1.0.0",
                        "description": "Demo skill metadata",
                        "when_to_use": "When the demo skill is needed",
                        "permissions": ["local_python"],
                    }
                ),
                encoding="utf-8",
            )
            (skill_dir / "SKILL.md").write_text(
                "BODY-SECRET-DEMO",
                encoding="utf-8",
            )
            registry = SkillRegistry.discover([skill_root])
            runtime = build_runtime(
                cwd,
                skill_registry=registry,
                connector_registry=ConnectorRegistry(),
            )
            names = {
                schema["function"]["name"]
                for schema in runtime.tool_schemas
            }
            self.assertIn("load_skill", names)
            self.assertIn("demo_skill", runtime.system_prompt)
            self.assertIn("Demo skill metadata", runtime.system_prompt)
            self.assertNotIn("BODY-SECRET-DEMO", runtime.system_prompt)
            self.assertEqual(
                runtime.manifest["skills"],
                [
                    {
                        "name": "demo_skill",
                        "version": "1.0.0",
                        "permissions": ["local_python"],
                    }
                ],
            )
            raw = runtime.toolbox.execute("load_skill", {"name": "demo_skill"})
            loaded = json.loads(raw)
            self.assertEqual(loaded["body"], "BODY-SECRET-DEMO")
            self.assertFalse(loaded["permissions_enforced"])


if __name__ == "__main__":
    unittest.main()
