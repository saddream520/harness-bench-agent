from __future__ import annotations

import os
import re
from dataclasses import dataclass, replace


TIME_PROFILE_ENV = "HB_TIME_PROFILE"
TIME_BUDGET_ENV = "HB_TIME_BUDGET"
FINAL_RESERVE_ENV = "HB_FINAL_RESERVE"
DEFAULT_TIME_PROFILE = "benchmark"

# Profile defaults: (total budget seconds, final-staging reserve seconds).
PROFILE_DEFAULTS: dict[str, tuple[float, float]] = {
    "benchmark": (165.0, 30.0),
    "general": (900.0, 60.0),
}

# Benchmarks give long cryptography tasks much more wall-clock time than
# web-research questions.  Extend only when such a task is actually detected
# (or its skill is loaded), while keeping the network-oriented default intact.
SKILL_TIME_EXTENSIONS: dict[str, tuple[float, float]] = {
    "cryptanalysis": (570.0, 45.0),
}

_CRYPTO_TERMS = (
    "密文",
    "明文",
    "解密",
    "破译",
    "密码分析",
    "密码学",
    "凯撒",
    "维吉尼亚",
    "希尔密码",
    "栅栏密码",
    "摩斯密码",
    "摩尔斯",
    "异或加密",
)

_CRYPTO_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bciphertext\b",
        r"\bcipher\b",
        r"\bplaintext\b",
        r"\bencrypt(?:ed|ing|ion)?\b",
        r"\bdecrypt(?:ed|ing|ion)?\b",
        r"\bdecipher(?:ed|ing)?\b",
        r"\bcryptanalysis\b",
        r"\bcryptography\b",
        r"\bcaesar\b",
        r"\bvigen[eè]re\b",
        r"\bhill\s+cipher\b",
        r"\batbash\b",
        r"\brail\s+fence\b",
        r"\bmorse\b",
        r"\bsubstitution\s+cipher\b",
        r"\brsa\b",
        r"\bxor\b",
        r"\bflag\{",
    )
)

ENV_BUDGET_MIN = 30.0
ENV_BUDGET_MAX = 900.0
ENV_FINAL_RESERVE_MIN = 5.0
ENV_FINAL_RESERVE_MAX = 120.0
MIN_BUDGET = 5.0
MIN_FINAL_RESERVE = 2.0
LOCAL_COMPUTE_DEFAULT_TIMEOUT = 15


def detect_task_kind(prompt: str) -> str:
    """Best-effort task-family hint used only for time-budget selection."""
    text = prompt.casefold()
    if any(term in text for term in _CRYPTO_TERMS):
        return "cryptanalysis"
    if any(pattern.search(text) for pattern in _CRYPTO_PATTERNS):
        return "cryptanalysis"
    return "generic"


def _env_float(name: str, low: float, high: float) -> float | None:
    raw = os.environ.get(name)
    if raw is None:
        return None
    try:
        value = float(raw)
    except ValueError:
        return None
    return max(low, min(value, high))


@dataclass(frozen=True)
class TimePolicy:
    """Effective time budget and final-staging reserve for one Agent run."""

    profile: str
    time_budget: float
    final_reserve: float
    budget_overridden: bool = False
    reserve_overridden: bool = False

    @classmethod
    def resolve(
        cls,
        *,
        time_budget: float | None = None,
        final_reserve: float | None = None,
        task_kind: str | None = None,
    ) -> "TimePolicy":
        """Resolve profile defaults, environment overrides and explicit arguments.

        Precedence is explicit argument > environment > selected profile default.
        A cryptanalysis task gets the longer skill budget unless the total
        budget was explicitly supplied by a caller or HB_TIME_BUDGET.
        """
        profile = (
            os.environ.get(TIME_PROFILE_ENV, DEFAULT_TIME_PROFILE).strip().lower()
            or DEFAULT_TIME_PROFILE
        )
        if profile not in PROFILE_DEFAULTS:
            choices = ", ".join(sorted(PROFILE_DEFAULTS))
            raise ValueError(
                f"{TIME_PROFILE_ENV} 只支持 {choices}，当前为 {profile!r}"
            )
        default_budget, default_reserve = PROFILE_DEFAULTS[profile]
        budget_from_env = _env_float(
            TIME_BUDGET_ENV,
            ENV_BUDGET_MIN,
            ENV_BUDGET_MAX,
        )
        reserve_from_env = _env_float(
            FINAL_RESERVE_ENV,
            ENV_FINAL_RESERVE_MIN,
            ENV_FINAL_RESERVE_MAX,
        )
        budget = (
            default_budget
            if budget_from_env is None
            else budget_from_env
        )
        reserve = (
            default_reserve
            if reserve_from_env is None
            else reserve_from_env
        )
        if time_budget is not None:
            budget = float(time_budget)
        if final_reserve is not None:
            reserve = float(final_reserve)
        budget = max(MIN_BUDGET, budget)
        reserve = max(MIN_FINAL_RESERVE, min(reserve, budget - 3.0))
        policy = cls(
            profile=profile,
            time_budget=budget,
            final_reserve=reserve,
            budget_overridden=(
                time_budget is not None or budget_from_env is not None
            ),
            reserve_overridden=(
                final_reserve is not None or reserve_from_env is not None
            ),
        )
        if task_kind:
            extended = policy.extended_for_skill(task_kind)
            if extended is not None:
                policy = extended
        return policy

    def extended_for_skill(self, skill_name: str) -> "TimePolicy | None":
        """Return a longer policy for a skill that needs more wall-clock time.

        An explicit total budget wins over automatic extensions.  An explicit
        final reserve is kept; otherwise the skill's safer reserve is used.
        """
        target = SKILL_TIME_EXTENSIONS.get(skill_name)
        if target is None or self.budget_overridden:
            return None
        target_budget, target_reserve = target
        budget = max(self.time_budget, target_budget)
        reserve = (
            self.final_reserve
            if self.reserve_overridden
            else max(self.final_reserve, target_reserve)
        )
        reserve = max(MIN_FINAL_RESERVE, min(reserve, budget - 3.0))
        if budget == self.time_budget and reserve == self.final_reserve:
            return None
        return replace(self, time_budget=budget, final_reserve=reserve)
