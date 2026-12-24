from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from hb_agent.time_policy import TimePolicy


class TimePolicyTests(unittest.TestCase):
    def _resolve(
        self,
        env: dict[str, str],
        **overrides: float | None,
    ) -> TimePolicy:
        with patch.dict(os.environ, env, clear=True):
            return TimePolicy.resolve(**overrides)

    def test_benchmark_profile_is_the_default(self) -> None:
        policy = self._resolve({})
        self.assertEqual(policy.profile, "benchmark")
        self.assertEqual(policy.time_budget, 165.0)
        self.assertEqual(policy.final_reserve, 30.0)

    def test_general_profile_has_a_longer_budget(self) -> None:
        policy = self._resolve({"HB_TIME_PROFILE": " General "})
        self.assertEqual(policy.profile, "general")
        self.assertEqual(policy.time_budget, 900.0)
        self.assertEqual(policy.final_reserve, 60.0)

    def test_environment_overrides_profile_defaults(self) -> None:
        policy = self._resolve(
            {
                "HB_TIME_PROFILE": "general",
                "HB_TIME_BUDGET": "450",
                "HB_FINAL_RESERVE": "20",
            }
        )
        self.assertEqual(policy.profile, "general")
        self.assertEqual(policy.time_budget, 450.0)
        self.assertEqual(policy.final_reserve, 20.0)

    def test_environment_values_are_bounded(self) -> None:
        policy = self._resolve(
            {"HB_TIME_BUDGET": "9999", "HB_FINAL_RESERVE": "999"}
        )
        self.assertEqual(policy.time_budget, 900.0)
        self.assertEqual(policy.final_reserve, 120.0)

        policy = self._resolve(
            {"HB_TIME_BUDGET": "10", "HB_FINAL_RESERVE": "1"}
        )
        self.assertEqual(policy.time_budget, 30.0)
        self.assertEqual(policy.final_reserve, 5.0)

    def test_explicit_arguments_override_environment_and_profile(self) -> None:
        policy = self._resolve(
            {
                "HB_TIME_PROFILE": "general",
                "HB_TIME_BUDGET": "450",
                "HB_FINAL_RESERVE": "20",
            },
            time_budget=100.0,
            final_reserve=7.0,
        )
        self.assertEqual(policy.profile, "general")
        self.assertEqual(policy.time_budget, 100.0)
        self.assertEqual(policy.final_reserve, 7.0)

    def test_reserve_is_clamped_below_the_total_budget(self) -> None:
        policy = self._resolve(
            {"HB_TIME_BUDGET": "30", "HB_FINAL_RESERVE": "120"}
        )
        self.assertEqual(policy.time_budget, 30.0)
        self.assertEqual(policy.final_reserve, 27.0)

    def test_invalid_profile_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self._resolve({"HB_TIME_PROFILE": "unlimited"})


if __name__ == "__main__":
    unittest.main()
