from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from hb_agent.time_policy import TimePolicy, detect_task_kind


class TimePolicyTests(unittest.TestCase):
    def _resolve(
        self,
        env: dict[str, str],
        **overrides: object,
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

    def test_cryptanalysis_task_gets_the_longer_skill_budget(self) -> None:
        policy = self._resolve({}, task_kind="cryptanalysis")
        self.assertEqual(policy.profile, "benchmark")
        self.assertEqual(policy.time_budget, 570.0)
        self.assertEqual(policy.final_reserve, 45.0)
        self.assertFalse(policy.budget_overridden)

    def test_explicit_budget_blocks_automatic_cryptanalysis_extension(self) -> None:
        policy = self._resolve(
            {"HB_TIME_BUDGET": "90", "HB_FINAL_RESERVE": "20"},
            task_kind="cryptanalysis",
        )
        self.assertEqual(policy.time_budget, 90.0)
        self.assertEqual(policy.final_reserve, 20.0)
        self.assertTrue(policy.budget_overridden)

        explicit = self._resolve(
            {},
            task_kind="cryptanalysis",
            time_budget=80.0,
            final_reserve=15.0,
        )
        self.assertEqual(explicit.time_budget, 80.0)
        self.assertEqual(explicit.final_reserve, 15.0)

    def test_cryptanalysis_extension_respects_a_custom_final_reserve(self) -> None:
        policy = self._resolve(
            {"HB_FINAL_RESERVE": "20"},
            task_kind="cryptanalysis",
        )
        self.assertEqual(policy.time_budget, 570.0)
        self.assertEqual(policy.final_reserve, 20.0)
        self.assertTrue(policy.reserve_overridden)

    def test_skill_extension_is_idempotent_and_blocks_on_explicit_budget(self) -> None:
        baseline = self._resolve({}, task_kind="generic")
        extended = baseline.extended_for_skill("cryptanalysis")
        self.assertIsNotNone(extended)
        assert extended is not None
        self.assertEqual(extended.time_budget, 570.0)
        self.assertEqual(extended.final_reserve, 45.0)
        self.assertIsNone(extended.extended_for_skill("cryptanalysis"))
        self.assertIsNone(baseline.extended_for_skill("other_skill"))
        limited = self._resolve({"HB_TIME_BUDGET": "90"})
        self.assertIsNone(limited.extended_for_skill("cryptanalysis"))

    def test_task_detection_keeps_web_research_fast(self) -> None:
        self.assertEqual(
            detect_task_kind("请破译下面的密文：UIVG{GVHG}"),
            "cryptanalysis",
        )
        self.assertEqual(
            detect_task_kind("Decrypt this ciphertext and return the flag."),
            "cryptanalysis",
        )
        self.assertEqual(
            detect_task_kind(
                "请检索联合国教科文组织世界遗产项目，并整理来源。"
            ),
            "generic",
        )
        self.assertEqual(
            detect_task_kind("请检索关于数据库加密和密钥管理的公开资料。"),
            "generic",
        )


if __name__ == "__main__":
    unittest.main()
