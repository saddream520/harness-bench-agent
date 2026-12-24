from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hb_agent.skills import (
    BUILTIN_SKILLS_DIR,
    LOAD_SKILL_SCHEMA,
    SKILLS_DIRS_ENV,
    SkillError,
    SkillRegistry,
)


def write_skill(
    root: Path,
    name: str = "demo_skill",
    *,
    body: str | bytes = "Demo body",
    body_missing: bool = False,
    permissions: list[str] | None = None,
    resources: dict[str, str] | None = None,
) -> Path:
    directory = root / name
    directory.mkdir(parents=True)
    manifest = {
        "name": name,
        "version": "1.0.0",
        "description": "Demo description",
        "when_to_use": "When testing skills",
        "permissions": list(permissions or []),
    }
    (directory / "skill.json").write_text(
        json.dumps(manifest, ensure_ascii=False),
        encoding="utf-8",
    )
    if not body_missing:
        if isinstance(body, bytes):
            (directory / "SKILL.md").write_bytes(body)
        else:
            (directory / "SKILL.md").write_text(body, encoding="utf-8")
    for relative, content in (resources or {}).items():
        target = directory / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return directory


class SkillRegistryTests(unittest.TestCase):
    def test_builtin_catalog_is_lazy_and_loads_crypto_resources(self) -> None:
        registry = SkillRegistry.discover([BUILTIN_SKILLS_DIR])
        self.assertIn("cryptanalysis", registry.names())
        guidance = registry.prompt_guidance()
        self.assertIn("cryptanalysis", guidance)
        self.assertNotIn("Cryptanalysis workflow", guidance)
        loaded = registry.load("cryptanalysis")
        self.assertEqual(loaded["name"], "cryptanalysis")
        self.assertFalse(loaded["permissions_enforced"])
        self.assertIn("Cryptanalysis workflow", loaded["body"])
        self.assertIn("scripts/crypto_kit.py", loaded["resources"])

    def test_discover_does_not_read_skill_body(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_skill(root, body=b"\xff\xfe\x00")
            registry = SkillRegistry.discover([root])
            self.assertEqual(registry.errors, [])
            self.assertEqual(registry.names(), ("demo_skill",))
            self.assertIn("Demo description", registry.prompt_guidance())
            with self.assertRaisesRegex(SkillError, "UTF-8"):
                registry.load("demo_skill")

    def test_environment_adds_metadata_but_not_body(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_skill(
                root,
                body="TOP SECRET BODY",
                permissions=["network", "files"],
            )
            with patch.dict(os.environ, {SKILLS_DIRS_ENV: str(root)}, clear=False):
                registry = SkillRegistry.from_environment()
                self.assertIn("demo_skill", registry.names())
                self.assertIn("demo_skill", registry.prompt_guidance())
                self.assertNotIn("TOP SECRET BODY", registry.prompt_guidance())
                self.assertIn(
                    {
                        "name": "demo_skill",
                        "version": "1.0.0",
                        "permissions": ["files", "network"],
                    },
                    registry.manifest(),
                )
                self.assertEqual(
                    registry.load("demo_skill")["body"],
                    "TOP SECRET BODY",
                )

    def test_resources_are_loaded_and_path_escape_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_skill(
                root,
                resources={"scripts/tool.py": "print('ok')"},
            )
            (root / "outside.txt").write_text("outside", encoding="utf-8")
            registry = SkillRegistry.discover([root])
            loaded = registry.load("demo_skill", "scripts/tool.py")
            self.assertEqual(loaded["resource"], "scripts/tool.py")
            self.assertEqual(loaded["content"], "print('ok')")
            for bad in ("../outside.txt", "skill.json", "SKILL.md", "missing.txt"):
                with self.subTest(resource=bad):
                    with self.assertRaises(SkillError):
                        registry.load("demo_skill", bad)
            with self.assertRaises(SkillError):
                registry.load("missing_skill")

    def test_invalid_skill_is_reported_without_hiding_valid_skills(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_skill(root, name="good_skill")
            write_skill(root, name="bad_skill", body_missing=True)
            registry = SkillRegistry.discover([root])
            self.assertEqual(registry.names(), ("good_skill",))
            self.assertTrue(registry.errors)
            self.assertIn("bad_skill", registry.errors[0])

    def test_load_skill_schema_contract(self) -> None:
        function = LOAD_SKILL_SCHEMA["function"]
        self.assertEqual(function["name"], "load_skill")
        self.assertEqual(function["parameters"]["required"], ["name"])


if __name__ == "__main__":
    unittest.main()
