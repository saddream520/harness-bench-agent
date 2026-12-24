from __future__ import annotations

import hashlib
import json
import os
from typing import Any, Iterable


DEFAULT_MAX_IDENTICAL_CALLS = 2
DEFAULT_MAX_STALLED_STEPS = 4


def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
    except ValueError:
        value = default
    return max(minimum, min(value, maximum))


def _call_digest(name: str, arguments: Any) -> str:
    payload = json.dumps(
        [name, arguments],
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _result_digest(result: str) -> str:
    return hashlib.sha256(result.encode("utf-8")).hexdigest()


class LoopGuard:
    """Bounded protection against repeated calls and steps with no new output.

    The guard never blocks ``finish``; it only helps the model stop repeating
    tool calls that already produced every result they are going to produce.
    """

    def __init__(
        self,
        *,
        max_identical_calls: int = DEFAULT_MAX_IDENTICAL_CALLS,
        max_stalled_steps: int = DEFAULT_MAX_STALLED_STEPS,
    ) -> None:
        self.max_identical_calls = max(1, int(max_identical_calls))
        self.max_stalled_steps = max(1, int(max_stalled_steps))
        self._calls: dict[str, int] = {}
        self._results: set[str] = set()
        self._stalled_steps = 0

    @classmethod
    def from_environment(cls) -> "LoopGuard":
        return cls(
            max_identical_calls=_env_int(
                "HB_TOOL_REPEAT_LIMIT",
                DEFAULT_MAX_IDENTICAL_CALLS,
                1,
                20,
            ),
            max_stalled_steps=_env_int(
                "HB_MAX_STALLED_STEPS",
                DEFAULT_MAX_STALLED_STEPS,
                1,
                20,
            ),
        )

    @property
    def stalled_steps(self) -> int:
        return self._stalled_steps

    @property
    def should_stop(self) -> bool:
        return self._stalled_steps >= self.max_stalled_steps

    def check_call(self, name: str, arguments: Any) -> str | None:
        """Register one call attempt and return a user-facing block message."""
        key = _call_digest(name, arguments or {})
        count = self._calls.get(key, 0) + 1
        self._calls[key] = count
        if count <= self.max_identical_calls:
            return None
        return (
            f"工具错误: 相同调用 {name} 已重复 {count} 次。"
            "之前的返回不会因再次执行而自动变多；"
            "请改参数/改策略，或立即调用 finish 并明确报告已验证的结论与缺口。"
        )

    def note_step(self, results: Iterable[str]) -> int:
        """Record one agent step's executed tool results.

        A step is stalled when every executed result was already seen earlier
        in this run.  Steps where all calls were rejected count as stalled too.
        """
        fresh = False
        for result in results:
            digest = _result_digest(str(result))
            if digest not in self._results:
                self._results.add(digest)
                fresh = True
        if fresh:
            self._stalled_steps = 0
        else:
            self._stalled_steps += 1
        return self._stalled_steps
