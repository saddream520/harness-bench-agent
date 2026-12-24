from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hb_agent.connectors import (
    CONNECTORS_DIRS_ENV,
    CONNECTORS_ENV,
    ConnectorError,
    ConnectorRegistry,
    discover_connector_manifests,
)
from hb_agent.platform_registry import PlatformRegistry
from hb_agent.skills import SkillRegistry
from hb_agent.tool_registry import build_tool_schemas
from hb_agent.tools import Toolbox


def write_connector(
    root: Path,
    name: str = "demo_tools",
    tool_name: str = "echo_demo",
    *,
    marker: Path | None = None,
    fail: bool = False,
) -> Path:
    directory = root / name
    directory.mkdir(parents=True)
    manifest = {
        "name": name,
        "version": "1.0.0",
        "description": "Demo connector",
        "permissions": ["local_python"],
        "entrypoint": "entry.py",
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": tool_name,
                    "description": "Echo demo arguments",
                    "parameters": {
                        "type": "object",
                        "properties": {"value": {"type": "string"}},
                    },
                },
            }
        ],
    }
    (directory / "connector.json").write_text(
        json.dumps(manifest, ensure_ascii=False),
        encoding="utf-8",
    )
    marker_code = ""
    if marker is not None:
        marker_code = (
            "from pathlib import Path\n"
            f"Path({json.dumps(str(marker))}).write_text('imported', encoding='utf-8')\n"
        )
    if fail:
        call_body = '    raise RuntimeError("boom")\n'
    else:
        call_body = '    return {"tool": tool, "arguments": arguments}\n'
    entrypoint = (
        marker_code
        + "\n"
        + "def call_tool(tool, arguments):\n"
        + f"    if tool != {tool_name!r}:\n"
        + '        raise RuntimeError("unexpected tool")\n'
        + call_body
    )
    (directory / "entry.py").write_text(entrypoint, encoding="utf-8")
    return directory


class ConnectorRegistryTests(unittest.TestCase):
    def test_discovery_never_imports_connector_code(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            marker = root / "imported.txt"
            write_connector(root, marker=marker)
            manifests, errors = discover_connector_manifests([root])
            self.assertEqual(errors, [])
            self.assertIn("demo_tools", manifests)
            self.assertFalse(marker.exists())

    def test_disabled_connector_is_not_imported(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            marker = root / "imported.txt"
            write_connector(root, marker=marker)
            env = {
                CONNECTORS_DIRS_ENV: str(root),
                CONNECTORS_ENV: "",
            }
            with patch.dict(os.environ, env, clear=False):
                registry = ConnectorRegistry.from_environment()
            self.assertFalse(registry.has_connectors())
            self.assertEqual(registry.tool_names(), ())
            self.assertFalse(marker.exists())

    def test_explicit_enable_loads_and_executes_connector(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            marker = root / "imported.txt"
            write_connector(root, marker=marker)
            env = {
                CONNECTORS_DIRS_ENV: str(root),
                CONNECTORS_ENV: "demo_tools",
            }
            with patch.dict(os.environ, env, clear=False):
                registry = ConnectorRegistry.from_environment()
            self.assertTrue(registry.has_connectors())
            self.assertEqual(registry.connector_names(), ("demo_tools",))
            self.assertEqual(registry.tool_names(), ("echo_demo",))
            self.assertTrue(marker.exists())
            self.assertEqual(
                registry.manifest(),
                [
                    {
                        "name": "demo_tools",
                        "version": "1.0.0",
                        "permissions": ["local_python"],
                        "tool_names": ["echo_demo"],
                    }
                ],
            )
            raw = registry.call_tool("echo_demo", {"value": "hi"})
            self.assertEqual(
                json.loads(raw),
                {"tool": "echo_demo", "arguments": {"value": "hi"}},
            )

    def test_unknown_enabled_connector_raises(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            env = {
                CONNECTORS_DIRS_ENV: temp_dir,
                CONNECTORS_ENV: "missing_connector",
            }
            with patch.dict(os.environ, env, clear=False):
                with self.assertRaisesRegex(ConnectorError, "未发现"):
                    ConnectorRegistry.from_environment()

    def test_connector_tool_error_is_wrapped(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_connector(root, fail=True)
            env = {
                CONNECTORS_DIRS_ENV: str(root),
                CONNECTORS_ENV: "demo_tools",
            }
            with patch.dict(os.environ, env, clear=False):
                registry = ConnectorRegistry.from_environment()
            with self.assertRaisesRegex(ConnectorError, "boom"):
                registry.call_tool("echo_demo", {})
            with self.assertRaisesRegex(ConnectorError, "未知 connector 工具"):
                registry.call_tool("missing_tool", {})

    def test_tool_name_collision_with_builtin_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_connector(root, tool_name="read_file")
            env = {
                CONNECTORS_DIRS_ENV: str(root),
                CONNECTORS_ENV: "demo_tools",
            }
            with patch.dict(os.environ, env, clear=False):
                registry = ConnectorRegistry.from_environment()
            with self.assertRaisesRegex(ValueError, "read_file"):
                build_tool_schemas(
                    PlatformRegistry(object()),
                    connector_registry=registry,
                )

    def test_toolbox_dispatches_enabled_connector(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_connector(root)
            env = {
                CONNECTORS_DIRS_ENV: str(root),
                CONNECTORS_ENV: "demo_tools",
            }
            with patch.dict(os.environ, env, clear=False):
                registry = ConnectorRegistry.from_environment()
            toolbox = Toolbox(
                root,
                skill_registry=SkillRegistry(),
                connector_registry=registry,
            )
            names = {
                schema["function"]["name"]
                for schema in toolbox.tool_schemas()
            }
            self.assertIn("echo_demo", names)
            raw = toolbox.execute("echo_demo", {"value": "toolbox"})
            self.assertEqual(
                json.loads(raw),
                {"tool": "echo_demo", "arguments": {"value": "toolbox"}},
            )


if __name__ == "__main__":
    unittest.main()
