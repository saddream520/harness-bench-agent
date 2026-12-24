from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from hb_agent.history import HistoryError, HistoryResolver
from hb_agent.timeutil import today_iso
from hb_agent.tool_registry import BASE_TOOL_SCHEMAS
from hb_agent.tools import Toolbox
from hb_agent.webtools import WebError


class FakeWeb:
    _jina_disabled = False
    _anysearch_disabled = True


class HistoryPointTests(unittest.TestCase):
    def setUp(self) -> None:
        self.resolver = HistoryResolver(FakeWeb())

    def resolve(self, **arguments: Any) -> dict[str, Any]:
        return json.loads(self.resolver.resolve(arguments))

    def test_direct_as_of_reading_is_exact(self) -> None:
        result = self.resolve(
            mode="point_in_time",
            target="回答数",
            as_of="2026-12-09",
            readings=[
                {
                    "date": "2026-12-09",
                    "value": 21132,
                    "source": "snapshot",
                }
            ],
        )
        self.assertEqual(result["status"], "exact")
        self.assertEqual(result["value"], 21132)
        self.assertEqual(result["method"], "direct_reading")

    def test_current_value_minus_complete_post_cutoff_changes(self) -> None:
        result = self.resolve(
            mode="point_in_time",
            target="回答数",
            as_of="2026-12-09",
            readings=[
                {
                    "date": "2026-12-22",
                    "value": 21593,
                    "source": "profile-api",
                }
            ],
            changes=[
                {"date": "2026-12-09", "delta": 5, "source": "cutoff-day"},
                {"date": "2026-12-10", "delta": 200, "source": "answers"},
                {"date": "2026-12-21", "delta": 241, "source": "answers"},
                {"date": "2026-12-23", "delta": 999, "source": "after-anchor"},
            ],
            changes_coverage={
                "start": "2026-12-10",
                "end": "2026-12-31",
                "complete": True,
            },
        )
        self.assertEqual(result["status"], "derived")
        self.assertEqual(result["value"], 21152)
        self.assertEqual(result["method"], "reading_plus_changes")
        self.assertIn("21593", result["formula"])
        self.assertEqual(result["evidence"][1]["count"], 2)

    def test_anchor_before_as_of_adds_changes_through_as_of(self) -> None:
        result = self.resolve(
            mode="point_in_time",
            target="累计值",
            as_of="2026-12-20",
            readings=[{"date": "2026-12-10", "value": 100}],
            changes=[
                {"date": "2026-12-10", "delta": 999},
                {"date": "2026-12-15", "delta": 5},
                {"date": "2026-12-20", "delta": 7},
                {"date": "2026-12-21", "delta": 1000},
            ],
            changes_coverage={
                "start": "2026-12-10",
                "end": "2026-12-21",
                "complete": True,
            },
        )
        self.assertEqual(result["status"], "derived")
        self.assertEqual(result["value"], 112)

    def test_change_on_as_of_day_is_not_subtracted(self) -> None:
        result = self.resolve(
            mode="point_in_time",
            target="累计值",
            as_of="2026-12-09",
            readings=[{"date": "2026-12-22", "value": 110}],
            changes=[
                {"date": "2026-12-09", "delta": 5},
                {"date": "2026-12-10", "delta": 2},
                {"date": "2026-12-22", "delta": 3},
            ],
            changes_coverage={
                "start": "2026-12-10",
                "end": "2026-12-22",
                "complete": True,
            },
        )
        self.assertEqual(result["status"], "derived")
        self.assertEqual(result["value"], 105)

    def test_missing_or_insufficient_coverage_returns_partial(self) -> None:
        result = self.resolve(
            mode="point_in_time",
            target="回答数",
            as_of="2026-12-09",
            readings=[{"date": "2026-12-22", "value": 21593}],
            changes=[{"date": "2026-12-10", "delta": 200}],
            changes_coverage={
                "start": "2026-12-15",
                "end": "2026-12-22",
                "complete": True,
            },
        )
        self.assertEqual(result["status"], "partial")
        self.assertIsNone(result["value"])
        self.assertTrue(result["missing"])
        result = self.resolve(
            mode="point_in_time",
            target="回答数",
            as_of="2026-12-09",
            readings=[{"date": "2026-12-22", "value": 21593}],
            changes=[{"date": "2026-12-10", "delta": 200}],
        )
        self.assertEqual(result["status"], "partial")
        self.assertIsNone(result["value"])

    def test_conflicting_derivations_return_conflict(self) -> None:
        result = self.resolve(
            mode="point_in_time",
            target="累计值",
            as_of="2026-12-15",
            readings=[
                {"date": "2026-12-10", "value": 100, "source": "a"},
                {"date": "2026-12-20", "value": 120, "source": "b"},
            ],
            changes=[
                {"date": "2026-12-11", "delta": 5},
                {"date": "2026-12-16", "delta": 5},
                {"date": "2026-12-17", "delta": 5},
            ],
            changes_coverage={
                "start": "2026-12-10",
                "end": "2026-12-20",
                "complete": True,
            },
        )
        self.assertEqual(result["status"], "conflict")
        self.assertIsNone(result["value"])
        self.assertGreaterEqual(len(result["candidates"]), 2)

    def test_direct_and_derived_disagreement_is_conflict(self) -> None:
        result = self.resolve(
            mode="point_in_time",
            target="回答数",
            as_of="2026-12-09",
            readings=[
                {"date": "2026-12-09", "value": 21132, "source": "snapshot"},
                {"date": "2026-12-22", "value": 21593, "source": "profile"},
            ],
            changes=[{"date": "2026-12-10", "delta": 400}],
            changes_coverage={
                "start": "2026-12-10",
                "end": "2026-12-22",
                "complete": True,
            },
        )
        self.assertEqual(result["status"], "conflict")
        self.assertIsNone(result["value"])

    def test_unit_conflict_raises(self) -> None:
        with self.assertRaises(HistoryError):
            self.resolve(
                mode="point_in_time",
                target="金额",
                as_of="2026-12-09",
                unit="美元",
                readings=[
                    {"date": "2026-12-09", "value": 10, "unit": "港元"}
                ],
            )


class HistoryPeriodTests(unittest.TestCase):
    def setUp(self) -> None:
        self.resolver = HistoryResolver(FakeWeb())

    def resolve(self, **arguments: Any) -> dict[str, Any]:
        return json.loads(self.resolver.resolve(arguments))

    def test_reported_period_value_is_exact(self) -> None:
        result = self.resolve(
            mode="period",
            target="上市开支",
            period={"start": "2026-01-01", "end": "2026-06-30"},
            aggregation="reported",
            readings=[
                {
                    "period_start": "2026-01-01",
                    "period_end": "2026-06-30",
                    "value": 123.4,
                    "unit": "百万美元",
                    "source": "interim report",
                }
            ],
        )
        self.assertEqual(result["status"], "exact")
        self.assertEqual(result["value"], 123.4)
        self.assertEqual(result["method"], "reported_period_reading")
        self.assertEqual(result["unit"], "百万美元")

    def test_reported_period_mismatch_is_partial(self) -> None:
        result = self.resolve(
            mode="period",
            target="上市开支",
            period={"start": "2026-01-01", "end": "2026-06-30"},
            aggregation="reported",
            readings=[
                {
                    "period_start": "2025-01-01",
                    "period_end": "2025-06-30",
                    "value": 100,
                }
            ],
        )
        self.assertEqual(result["status"], "partial")
        self.assertIsNone(result["value"])

    def test_period_sum_from_dated_readings(self) -> None:
        result = self.resolve(
            mode="period",
            target="新增用户",
            period={"start": "2026-01-01", "end": "2026-01-31"},
            aggregation="sum",
            readings=[
                {"date": "2026-01-01", "value": 10},
                {"date": "2026-01-15", "value": 20},
                {"date": "2026-02-01", "value": 999},
            ],
            series_coverage={
                "start": "2026-01-01",
                "end": "2026-01-31",
                "complete": True,
            },
        )
        self.assertEqual(result["status"], "derived")
        self.assertEqual(result["value"], 30)
        self.assertEqual(result["method"], "aggregate_dated_readings")

    def test_period_series_requires_complete_coverage(self) -> None:
        result = self.resolve(
            mode="period",
            target="新增用户",
            period={"start": "2026-01-01", "end": "2026-01-31"},
            aggregation="sum",
            readings=[{"date": "2026-01-01", "value": 10}],
            series_coverage={
                "start": "2026-01-10",
                "end": "2026-01-31",
                "complete": True,
            },
        )
        self.assertEqual(result["status"], "partial")
        self.assertIsNone(result["value"])

    def test_period_aggregations(self) -> None:
        readings = [
            {"date": "2026-01-01", "value": 10},
            {"date": "2026-01-02", "value": 20},
            {"date": "2026-01-03", "value": 20},
        ]
        coverage = {
            "start": "2026-01-01",
            "end": "2026-01-31",
            "complete": True,
        }
        base = dict(
            mode="period",
            target="日值",
            period={"start": "2026-01-01", "end": "2026-01-31"},
            readings=readings,
            series_coverage=coverage,
        )
        for aggregation, expected in (
            ("latest", 20),
            ("first", 10),
            ("max", 20),
            ("min", 10),
            ("count", 3),
            ("average", 50 / 3),
        ):
            with self.subTest(aggregation=aggregation):
                result = self.resolve(aggregation=aggregation, **base)
                self.assertEqual(result["status"], "derived")
                self.assertAlmostEqual(result["value"], expected, places=9)

    def test_duplicate_dates_conflict_and_identical_values_dedupe(self) -> None:
        coverage = {
            "start": "2026-01-01",
            "end": "2026-01-31",
            "complete": True,
        }
        result = self.resolve(
            mode="period",
            target="新增用户",
            period={"start": "2026-01-01", "end": "2026-01-31"},
            aggregation="sum",
            readings=[
                {"date": "2026-01-01", "value": 10},
                {"date": "2026-01-01", "value": 10},
                {"date": "2026-01-02", "value": 20},
            ],
            series_coverage=coverage,
        )
        self.assertEqual(result["value"], 30)
        result = self.resolve(
            mode="period",
            target="新增用户",
            period={"start": "2026-01-01", "end": "2026-01-31"},
            aggregation="sum",
            readings=[
                {"date": "2026-01-01", "value": 10},
                {"date": "2026-01-01", "value": 11},
            ],
            series_coverage=coverage,
        )
        self.assertEqual(result["status"], "conflict")
        self.assertIsNone(result["value"])

    def test_empty_complete_series_count_and_sum_are_zero(self) -> None:
        coverage = {
            "start": "2026-01-01",
            "end": "2026-01-31",
            "complete": True,
        }
        for aggregation in ("sum", "count"):
            result = self.resolve(
                mode="period",
                target="新增用户",
                period={"start": "2026-01-01", "end": "2026-01-31"},
                aggregation=aggregation,
                readings=[],
                series_coverage=coverage,
            )
            self.assertEqual(result["status"], "derived")
            self.assertEqual(result["value"], 0)

    def test_changes_basis_sum(self) -> None:
        result = self.resolve(
            mode="period",
            target="累计值变化",
            period={"start": "2026-01-01", "end": "2026-01-31"},
            basis="changes",
            aggregation="sum",
            changes=[
                {"date": "2026-01-01", "delta": 5},
                {"date": "2026-01-31", "delta": -2},
                {"date": "2026-02-01", "delta": 100},
            ],
            changes_coverage={
                "start": "2026-01-01",
                "end": "2026-01-31",
                "complete": True,
            },
        )
        self.assertEqual(result["status"], "derived")
        self.assertEqual(result["value"], 3)
        self.assertEqual(result["method"], "aggregate_changes")

    def test_changes_basis_requires_complete_coverage(self) -> None:
        result = self.resolve(
            mode="period",
            target="累计值变化",
            period={"start": "2026-01-01", "end": "2026-01-31"},
            basis="changes",
            aggregation="sum",
            changes=[{"date": "2026-01-01", "delta": 5}],
            changes_coverage={"complete": False},
        )
        self.assertEqual(result["status"], "partial")
        self.assertIsNone(result["value"])

    def test_ambiguous_basis_and_invalid_aggregation_raise(self) -> None:
        with self.assertRaises(HistoryError):
            self.resolve(
                mode="period",
                target="x",
                period={"start": "2026-01-01", "end": "2026-01-31"},
                aggregation="sum",
                readings=[{"date": "2026-01-01", "value": 1}],
                changes=[{"date": "2026-01-01", "delta": 1}],
            )
        with self.assertRaises(HistoryError):
            self.resolve(
                mode="period",
                target="x",
                period={"start": "2026-01-01", "end": "2026-01-31"},
                basis="changes",
                aggregation="latest",
                changes=[{"date": "2026-01-01", "delta": 1}],
            )


class HistoryPlatformTests(unittest.TestCase):
    class _StubRegistry:
        def __init__(self, result: Any) -> None:
            self.result = result
            self.calls: list[str] = []

        def observe(
            self,
            target: str,
            platform: Any = None,
            metrics: Any = None,
        ) -> dict[str, Any]:
            self.calls.append(target)
            if callable(self.result):
                return self.result(target)
            return self.result

    def test_platform_observation_is_a_dated_reading_and_is_cached(self) -> None:
        registry = self._StubRegistry(
            lambda url: {
                "status": "ok",
                "url": url,
                "source": "zhihu-api",
                "source_url": url,
                "metrics": {"answer_count": 21588},
                "metric_labels": {"answer_count": "回答数"},
            }
        )

        resolver = HistoryResolver(FakeWeb(), registry)
        result = json.loads(
            resolver.resolve(
                {
                    "mode": "point_in_time",
                    "target": "回答数",
                    "as_of": today_iso(),
                    "source_url": "https://www.zhihu.com/people/example",
                    "metric": "回答数",
                }
            )
        )
        self.assertEqual(result["status"], "exact")
        self.assertEqual(result["value"], 21588)
        self.assertEqual(result["platform_observation"]["value"], 21588)
        resolver.resolve(
            {
                "mode": "point_in_time",
                "target": "回答数",
                "as_of": today_iso(),
                "source_url": "https://www.zhihu.com/people/example",
                "metric": "answer_count",
            }
        )
        self.assertEqual(len(registry.calls), 1)

    def test_platform_fetch_failure_does_not_become_exact(self) -> None:
        registry = self._StubRegistry(
            {"status": "unavailable", "detail": "upstream down"}
        )
        resolver = HistoryResolver(FakeWeb(), registry)
        result = json.loads(
            resolver.resolve(
                {
                    "mode": "point_in_time",
                    "target": "回答数",
                    "as_of": "2026-12-09",
                    "source_url": "https://www.zhihu.com/people/example",
                    "metric": "answer_count",
                }
            )
        )
        self.assertEqual(result["status"], "partial")
        self.assertIsNone(result["value"])
        self.assertTrue(any("平台当前观测获取失败" in item for item in result["warnings"]))

    def test_unknown_metric_lists_available_metrics(self) -> None:
        registry = self._StubRegistry(
            {
                "status": "ok",
                "metrics": {"answer_count": 1},
                "metric_labels": {"answer_count": "回答数"},
            }
        )
        resolver = HistoryResolver(FakeWeb(), registry)
        with self.assertRaises(HistoryError) as context:
            resolver.resolve(
                {
                    "mode": "point_in_time",
                    "target": "x",
                    "as_of": today_iso(),
                    "source_url": "https://www.zhihu.com/people/example",
                    "metric": "不存在",
                }
            )
        self.assertIn("answer_count", str(context.exception))


class HistoryToolTests(unittest.TestCase):
    def test_toolbox_dispatches_and_caches_history(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            toolbox = Toolbox(Path(temporary))
            arguments = {
                "mode": "point_in_time",
                "target": "回答数",
                "as_of": "2026-12-09",
                "readings": [{"date": "2026-12-09", "value": 21132}],
            }
            first = json.loads(toolbox.execute("history", arguments))
            second = json.loads(toolbox.execute("history", arguments))
            self.assertEqual(first["status"], "exact")
            self.assertEqual(second["status"], "exact")
            self.assertTrue(second.get("cached"))

    def test_history_input_file_and_override(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "history_input.json").write_text(
                json.dumps(
                    {
                        "mode": "point_in_time",
                        "target": "旧目标",
                        "as_of": "2026-12-09",
                        "readings": [
                            {"date": "2026-12-09", "value": 21132}
                        ],
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            toolbox = Toolbox(directory)
            result = json.loads(
                toolbox.execute(
                    "history",
                    {
                        "input_file": "history_input.json",
                        "target": "覆盖目标",
                    },
                )
            )
            self.assertEqual(result["status"], "exact")
            self.assertEqual(result["target"], "覆盖目标")
            self.assertEqual(result["value"], 21132)

    def test_history_schema_is_registered(self) -> None:
        names = {item["function"]["name"] for item in BASE_TOOL_SCHEMAS}
        self.assertIn("history", names)


if __name__ == "__main__":
    unittest.main()
