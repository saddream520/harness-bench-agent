from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hb_agent.workspace_guard import PROTECTED_PATHS_ENV, WorkspaceGuard


class WorkspaceGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cwd = Path(self.tmp.name).resolve()
        self.trace_dir = self.cwd / "题目调用轨迹"
        self.trace_dir.mkdir()
        self.trace_file = self.trace_dir / "trace.json"
        self.trace_file.write_text("{}", encoding="utf-8")

    def test_runner_trace_and_own_trace_are_protected(self) -> None:
        with mock.patch.dict(os.environ, {PROTECTED_PATHS_ENV: ""}):
            guard = WorkspaceGuard(self.cwd)
        self.assertTrue(guard.is_protected(self.trace_dir))
        self.assertTrue(guard.is_protected(self.trace_file))
        self.assertTrue(
            guard.is_protected(self.cwd / "normal" / ".." / "题目调用轨迹" / "trace.json")
        )
        self.assertTrue(guard.is_protected(self.cwd / "nested" / "hb_trace_x.jsonl"))
        self.assertFalse(guard.is_protected(self.cwd / "answer.txt"))

    def test_environment_paths_are_protected_relative_and_absolute(self) -> None:
        private = self.cwd / "private"
        private.mkdir()
        private_file = private / "secret.txt"
        private_file.write_text("secret", encoding="utf-8")
        absolute_dir = self.cwd / "absolute-private"
        absolute_dir.mkdir()
        absolute_file = absolute_dir / "secret.txt"
        absolute_file.write_text("secret", encoding="utf-8")
        raw = os.pathsep.join(("private", str(absolute_file)))
        with mock.patch.dict(os.environ, {PROTECTED_PATHS_ENV: raw}):
            guard = WorkspaceGuard(self.cwd)
        self.assertTrue(guard.is_protected(private_file))
        self.assertTrue(guard.is_protected(absolute_file))
        self.assertFalse(guard.is_protected(self.cwd / "public.txt"))


if __name__ == "__main__":
    unittest.main()
