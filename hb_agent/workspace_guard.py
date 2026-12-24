from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable

PROTECTED_PATHS_ENV = "HB_PROTECTED_PATHS"
DEFAULT_PROTECTED_NAMES = ("题目调用轨迹",)


def _configured_paths(raw: str) -> list[Path]:
    """Parse relative/absolute roots from an environment-style path list."""
    paths: list[Path] = []
    for piece in raw.replace("\n", os.pathsep).split(os.pathsep):
        value = piece.strip().strip('"').strip("'")
        if not value:
            continue
        try:
            paths.append(Path(os.path.expanduser(value)))
        except (OSError, RuntimeError, ValueError):
            continue
    return paths


class WorkspaceGuard:
    """Shared protected-path policy for tools, snapshots, and result outputs.

    The Runner may write trace files such as ``题目调用轨迹/trace.json`` inside
    the task workspace.  Those files must not be visible to the model, included
    in change snapshots, or submitted as deliverables.  The same guard also
    blocks the Agent's own ``hb_trace_*.jsonl`` files and any extra roots
    configured through ``HB_PROTECTED_PATHS``.
    """

    def __init__(
        self,
        cwd: Path,
        extra_paths: Iterable[Path] = (),
    ) -> None:
        self.cwd = Path(cwd).resolve()
        raw_paths: list[Path] = [self.cwd / name for name in DEFAULT_PROTECTED_NAMES]
        raw_paths.extend(
            _configured_paths(os.environ.get(PROTECTED_PATHS_ENV, ""))
        )
        raw_paths.extend(Path(item) for item in extra_paths)
        roots: list[Path] = []
        for path in raw_paths:
            try:
                candidate = Path(path)
                if not candidate.is_absolute():
                    candidate = self.cwd / candidate
                resolved = candidate.resolve()
            except (OSError, RuntimeError, ValueError):
                continue
            if resolved not in roots:
                roots.append(resolved)
        self._roots = tuple(roots)

    @staticmethod
    def is_own_trace_file(path: Path) -> bool:
        return path.name.startswith("hb_trace_") and path.suffix.lower() == ".jsonl"

    def is_protected(self, path: Path) -> bool:
        """Return True when *path* is a protected trace or private root."""
        try:
            candidate = Path(path).resolve()
        except (OSError, RuntimeError, ValueError):
            return False
        if self.is_own_trace_file(candidate):
            return True
        for root in self._roots:
            try:
                if candidate == root or root in candidate.parents:
                    return True
            except OSError:
                continue
        return False
