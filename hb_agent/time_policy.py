from __future__ import annotations

import os
from dataclasses import dataclass


TIME_PROFILE_ENV = "HB_TIME_PROFILE"
TIME_BUDGET_ENV = "HB_TIME_BUDGET"
FINAL_RESERVE_ENV = "HB_FINAL_RESERVE"
DEFAULT_TIME_PROFILE = "benchmark"

# Profile defaults: (total budget seconds, final-staging reserve seconds).
PROFILE_DEFAULTS: dict[str, tuple[float, float]] = {
    "benchmark": (165.0, 30.0),
    "general": (900.0, 60.0),
}

ENV_BUDGET_MIN = 30.0
ENV_BUDGET_MAX = 900.0
ENV_FINAL_RESERVE_MIN = 5.0
ENV_FINAL_RESERVE_MAX = 120.0
MIN_BUDGET = 5.0
MIN_FINAL_RESERVE = 2.0
LOCAL_COMPUTE_DEFAULT_TIMEOUT = 15


def _env_float(name: str, default: float, low: float, high: float) -> float:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return max(low, min(value, high))


@dataclass(frozen=True)
class TimePolicy:
    """Effective time budget and final-staging reserve for one Agent run."""

    profile: str
    time_budget: float
    final_reserve: float

    @classmethod
    def resolve(
        cls,
        *,
        time_budget: float | None = None,
        final_reserve: float | None = None,
    ) -> "TimePolicy":
        """Resolve profile defaults, environment overrides and explicit arguments.

        Precedence is explicit argument > environment > selected profile default.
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
        budget = _env_float(
            TIME_BUDGET_ENV,
            default_budget,
            ENV_BUDGET_MIN,
            ENV_BUDGET_MAX,
        )
        reserve = _env_float(
            FINAL_RESERVE_ENV,
            default_reserve,
            ENV_FINAL_RESERVE_MIN,
            ENV_FINAL_RESERVE_MAX,
        )
        if time_budget is not None:
            budget = float(time_budget)
        if final_reserve is not None:
            reserve = float(final_reserve)
        budget = max(MIN_BUDGET, budget)
        reserve = max(MIN_FINAL_RESERVE, min(reserve, budget - 3.0))
        return cls(
            profile=profile,
            time_budget=budget,
            final_reserve=reserve,
        )
